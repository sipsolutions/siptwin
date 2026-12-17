package ua

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"siptwin/internal/sip"
)

// counter returns an ID generator that makes repeatable IDs.
func counter(prefix string) func() string {
	var n atomic.Int64
	return func() string { return fmt.Sprintf("%s%d", prefix, n.Add(1)) }
}

// events collects events from both UA goroutines.
type events struct {
	mu   sync.Mutex
	list []Event
}

func (e *events) add(ev Event) { e.mu.Lock(); e.list = append(e.list, ev); e.mu.Unlock() }

func (e *events) count(kind EventKind) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, ev := range e.list {
		if ev.Kind == kind {
			n++
		}
	}
	return n
}

// pair starts bob, then alice with bob as her remote, both with the
// defaults of scripts.
func pair(t *testing.T, log *events) (alice, bob *UA) {
	t.Helper()
	var err error
	bob, err = New(Options{Name: "bob", Bind: "127.0.0.1:0", AutoOptions: true, AutoRetransmit: true, NewID: counter("b"), OnEvent: log.add})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { bob.Close() })
	alice, err = New(Options{Name: "alice", Bind: "127.0.0.1:0", Remote: bob.LocalAddr().String(), AutoOptions: true, AutoRetransmit: true, NewID: counter("a"), OnEvent: log.add})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { alice.Close() })
	return alice, bob
}

func request(t *testing.T, a *UA, method string, cseq int, extra string) *sip.Message {
	t.Helper()
	text := fmt.Sprintf("%s sip:bob@example.com SIP/2.0\r\nVia: SIP/2.0/UDP %s;branch=%s\r\nFrom: <sip:alice@x>;tag=%s\r\nTo: <sip:bob@x>%s\r\nCall-ID: %s\r\nCSeq: %d %s\r\nContent-Length: 0\r\n\r\n",
		method, a.LocalAddr(), a.NewBranch(), a.Tag(), extra, a.CallID(), cseq, method)
	m, err := sip.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func send(t *testing.T, a *UA, m *sip.Message) {
	t.Helper()
	dst, err := a.Destination(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Send(m.Bytes(), m, dst); err != nil {
		t.Fatal(err)
	}
}

func expect(t *testing.T, a *UA, spec Spec) *sip.Message {
	t.Helper()
	if spec.Timeout == 0 {
		spec.Timeout = 2 * time.Second
	}
	r, err := a.Expect(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}
	return r.Msg
}

func reply(t *testing.T, a *UA, req *sip.Message, code int) {
	t.Helper()
	resp := sip.NewResponse(req, code, "", a.Tag())
	resp.Set("Content-Length", "0")
	send(t, a, resp)
}

func TestCall(t *testing.T) {
	var log events
	alice, bob := pair(t, &log)

	send(t, alice, request(t, alice, "INVITE", 1, ""))
	inv := expect(t, bob, Spec{Want: []string{"INVITE"}})
	reply(t, bob, inv, 180)
	reply(t, bob, inv, 200)
	ok := expect(t, alice, Spec{Want: []string{"200"}, Method: "INVITE", Skip: []string{"180"}})
	if ok.ToTag() != bob.Tag() {
		t.Errorf("To tag %q, want bob's tag %q", ok.ToTag(), bob.Tag())
	}
	send(t, alice, request(t, alice, "ACK", 1, ";tag="+ok.ToTag()))
	expect(t, bob, Spec{Want: []string{"ACK"}})
	send(t, alice, request(t, alice, "BYE", 2, ";tag="+ok.ToTag()))
	bye := expect(t, bob, Spec{Want: []string{"BYE"}})
	reply(t, bob, bye, 200)
	expect(t, alice, Spec{Want: []string{"200"}, Method: "BYE"})

	if got := log.count(Skipped); got != 1 {
		t.Errorf("%d skipped events, want 1 (the 180)", got)
	}
	if alice.CallsUp() || bob.CallsUp() {
		t.Error("the call ended with the BYE")
	}
}

// hangup runs a.Hangup in the background, as the runner does after a
// failed file, while the test plays the SUT. The returned func waits for
// Hangup to return.
func hangup(a *UA) func() {
	done := make(chan struct{})
	go func() {
		a.Hangup(time.Now().Add(2 * time.Second))
		close(done)
	}()
	return func() { <-done }
}

// waitInbox waits until a message is queued for a.
func waitInbox(t *testing.T, a *UA) {
	t.Helper()
	for deadline := time.Now().Add(time.Second); len(a.inbox) == 0; {
		if time.Now().After(deadline) {
			t.Fatal("nothing queued")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestHangupOfTheUAC(t *testing.T) {
	var log events
	alice, bob := pair(t, &log)

	// A ringing INVITE is cancelled, and its 487 acknowledged.
	send(t, alice, request(t, alice, "INVITE", 1, ""))
	inv := expect(t, bob, Spec{Want: []string{"INVITE"}})
	reply(t, bob, inv, 180)
	wait := hangup(alice)
	cancel := expect(t, bob, Spec{Want: []string{"CANCEL"}})
	reply(t, bob, cancel, 200)
	reply(t, bob, inv, 487)
	expect(t, bob, Spec{Want: []string{"ACK"}})
	wait()

	// A 200 the script never took is acknowledged, then followed by a BYE.
	alice.NewCall()
	send(t, alice, request(t, alice, "INVITE", 1, ""))
	inv = expect(t, bob, Spec{Want: []string{"INVITE"}})
	reply(t, bob, inv, 200)
	waitInbox(t, alice)
	wait = hangup(alice)
	expect(t, bob, Spec{Want: []string{"ACK"}})
	bye := expect(t, bob, Spec{Want: []string{"BYE"}})
	if n, _ := bye.CSeq(); n != 2 || bye.ToTag() != bob.Tag() || bye.FromTag() != alice.Tag() {
		t.Errorf("BYE in the wrong dialog:\n%s", bye)
	}
	reply(t, bob, bye, 200)
	wait()
	if alice.CallsUp() {
		t.Error("the calls are over")
	}
	if err := bob.ExpectNone(t.Context(), 50*time.Millisecond); err != nil {
		t.Error(err)
	}
}

func TestHangupOfTheUAS(t *testing.T) {
	var log events
	alice, bob := pair(t, &log)

	// A ringing INVITE gets a 487.
	send(t, alice, request(t, alice, "INVITE", 1, ""))
	expect(t, bob, Spec{Want: []string{"INVITE"}})
	bob.Hangup(time.Now().Add(time.Second))
	expect(t, alice, Spec{Want: []string{"487"}, Method: "INVITE"})

	// An answered call gets a BYE to the INVITE's Contact, with From and
	// To swapped.
	alice.NewCall()
	inv := request(t, alice, "INVITE", 1, "")
	inv.Add("Contact", "<sip:alice@"+alice.LocalAddr().String()+">")
	send(t, alice, inv)
	reply(t, bob, expect(t, bob, Spec{Want: []string{"INVITE"}}), 200)
	wait := hangup(bob)
	expect(t, alice, Spec{Want: []string{"200"}, Method: "INVITE"})
	bye := expect(t, alice, Spec{Want: []string{"BYE"}})
	if bye.RequestURI() != "sip:alice@"+alice.LocalAddr().String() || bye.FromTag() != bob.Tag() || bye.ToTag() != alice.Tag() {
		t.Errorf("BYE in the wrong dialog:\n%s", bye)
	}
	reply(t, alice, bye, 200)
	wait()
	if bob.CallsUp() {
		t.Error("the calls are over")
	}
}

// A BYE the script took while it expected something else still gets its
// 200 when the file fails.
func TestHangupAnswersTakenBye(t *testing.T) {
	var log events
	alice, bob := pair(t, &log)
	inv := request(t, alice, "INVITE", 1, "")
	inv.Add("Contact", "<sip:alice@"+alice.LocalAddr().String()+">")
	send(t, alice, inv)
	got := expect(t, bob, Spec{Want: []string{"INVITE"}})
	reply(t, bob, got, 200)
	ok := expect(t, alice, Spec{Want: []string{"200"}, Method: "INVITE"})
	send(t, alice, request(t, alice, "ACK", 1, ";tag="+ok.ToTag()))
	expect(t, bob, Spec{Want: []string{"ACK"}})

	via := fmt.Sprintf("SIP/2.0/UDP %s;branch=%s", bob.LocalAddr(), bob.NewBranch())
	bye := sip.NewBye(got, ok, false, via, 1)
	bye.UpdateContentLength()
	if _, err := bob.Send(bye.Bytes(), bye, alice.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Expect(t.Context(), Spec{Want: []string{"INFO"}, Timeout: time.Second}); err == nil {
		t.Fatal("expect INFO took the BYE")
	}
	if !alice.CallsUp() {
		t.Fatal("the call is up until the BYE is answered")
	}
	wait := hangup(alice)
	expect(t, bob, Spec{Want: []string{"200"}, Method: "BYE"})
	wait()
	if alice.CallsUp() {
		t.Error("the call ended with the 200 to the BYE")
	}
	if err := bob.ExpectNone(t.Context(), 50*time.Millisecond); err != nil {
		t.Error(err)
	}
}

// A CANCEL the script took while it expected something else gets its 200,
// then the INVITE its 487.
func TestHangupAnswersTakenCancel(t *testing.T) {
	var log events
	alice, bob := pair(t, &log)
	inv := request(t, alice, "INVITE", 1, "")
	send(t, alice, inv)
	expect(t, bob, Spec{Want: []string{"INVITE"}})
	send(t, alice, sip.NewCancel(inv))
	if _, err := bob.Expect(t.Context(), Spec{Want: []string{"ACK"}, Timeout: time.Second}); err == nil {
		t.Fatal("expect ACK took the CANCEL")
	}
	wait := hangup(bob)
	expect(t, alice, Spec{Want: []string{"200"}, Method: "CANCEL"})
	expect(t, alice, Spec{Want: []string{"487"}, Method: "INVITE"})
	wait()
	if bob.CallsUp() {
		t.Error("the call ended with the 487")
	}
}

func TestHangupDeadline(t *testing.T) {
	var log events
	alice, bob := pair(t, &log)
	send(t, alice, request(t, alice, "INVITE", 1, ""))
	expect(t, bob, Spec{Want: []string{"INVITE"}})
	start := time.Now()
	alice.Hangup(start.Add(100 * time.Millisecond))
	if d := time.Since(start); d < 100*time.Millisecond || d > time.Second {
		t.Errorf("Hangup took %v, want the deadline (100 ms) when the SUT never answers", d)
	}
	expect(t, bob, Spec{Want: []string{"CANCEL"}})
}

func TestHangupWithQueuedStray(t *testing.T) {
	var log events
	alice, bob := pair(t, &log)
	send(t, alice, request(t, alice, "INVITE", 1, ""))
	inv := expect(t, bob, Spec{Want: []string{"INVITE"}})

	stray := sip.NewResponse(inv, 200, "", bob.Tag())
	stray.Set("Call-ID", "old-call")
	alice.inbox <- Incoming{Msg: stray, Src: bob.LocalAddr()}

	done := make(chan struct{})
	go func() {
		alice.Hangup(time.Now().Add(100 * time.Millisecond))
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Hangup blocked past its deadline after a stray response")
	}
	if log.count(Stray) != 1 {
		t.Error("expected the queued response to be logged as stray")
	}
	expect(t, bob, Spec{Want: []string{"CANCEL"}})
}

func TestUnexpectedAndTimeout(t *testing.T) {
	var log events
	alice, bob := pair(t, &log)

	send(t, alice, request(t, alice, "INVITE", 1, ""))
	r, err := bob.Expect(t.Context(), Spec{Want: []string{"BYE"}, Timeout: time.Second})
	if err == nil || !strings.Contains(err.Error(), "unexpected INVITE") {
		t.Errorf("want an unexpected-message error, got %v", err)
	}
	if r.Msg == nil || r.Msg.Method() != "INVITE" {
		t.Errorf("Expect must return the unexpected message with its error, got %v", r.Msg)
	}
	_, err = bob.Expect(t.Context(), Spec{Want: []string{"BYE"}, Timeout: 50 * time.Millisecond})
	if err == nil || err.Error() != "expect BYE: timeout after 50 ms" {
		t.Errorf("want a timeout error, got %v", err)
	}
}

func TestAlternatives(t *testing.T) {
	var log events
	alice, bob := pair(t, &log)

	send(t, alice, request(t, alice, "INVITE", 1, ""))
	inv := expect(t, bob, Spec{Want: []string{"INVITE"}})
	reply(t, bob, inv, 183)
	reply(t, bob, inv, 486)
	spec := Spec{Want: []string{"200", "183", "486"}, Method: "INVITE"}
	for _, want := range []int{183, 486} {
		if got := expect(t, alice, spec).StatusCode(); got != want {
			t.Errorf("got %d, want %d: the first message that matches any alternative", got, want)
		}
	}

	send(t, alice, request(t, alice, "BYE", 2, ";tag="+bob.Tag()))
	bye := expect(t, bob, Spec{Want: []string{"BYE", "200"}, Method: "INVITE"})
	reply(t, bob, bye, 200)
	_, err := alice.Expect(t.Context(), Spec{Want: []string{"BYE", "200"}, Method: "INVITE", Timeout: time.Second})
	if err == nil || err.Error() != "expect BYE or 200 (INVITE): unexpected 200 OK (BYE)" {
		t.Errorf("want an unexpected-message error, got %v", err)
	}
}

func TestExpectNone(t *testing.T) {
	var log events
	alice, bob := pair(t, &log)

	if err := bob.ExpectNone(t.Context(), 50*time.Millisecond); err != nil {
		t.Errorf("nothing was sent, got %v", err)
	}

	// A stray message is not part of the test.
	stray := request(t, alice, "BYE", 1, ";tag=x")
	stray.Set("Call-ID", "unknown")
	send(t, alice, stray)
	if err := bob.ExpectNone(t.Context(), 100*time.Millisecond); err != nil {
		t.Errorf("a stray message must be ignored, got %v", err)
	}

	send(t, alice, request(t, alice, "INVITE", 1, ""))
	err := bob.ExpectNone(t.Context(), time.Second)
	if err == nil || !strings.HasPrefix(err.Error(), "expect_none: unexpected INVITE sip:bob@example.com within 1000 ms") {
		t.Errorf("want an unexpected-message error, got %v", err)
	}
	if log.count(Received) != 1 {
		t.Errorf("%d received events, want 1 (the INVITE)", log.count(Received))
	}

	// A message already queued is seen even with no time to wait.
	send(t, alice, request(t, alice, "OPTIONS", 2, ";tag=y"))
	for deadline := time.Now().Add(time.Second); len(bob.inbox) == 0 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if err := bob.ExpectNone(t.Context(), 0); err == nil {
		t.Error("a queued message must fail ExpectNone(0)")
	}
}

func TestExpectNoneCanceledWithBusyInbox(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	u := &UA{inbox: make(chan Incoming, 2)}
	stray := Incoming{Msg: &sip.Message{StartLine: "SIP/2.0 200 OK"}}
	u.inbox <- stray
	u.inbox <- stray
	seen := 0
	u.opts.OnEvent = func(ev Event) {
		seen++
		cancel()
		// Keep the inbox ready, with a bound so a regression cannot hang.
		if seen < 100 {
			u.inbox <- stray
		}
	}
	if err := u.ExpectNone(ctx, time.Hour); err != context.Canceled || seen != 1 {
		t.Errorf("got %v after %d stray messages, want cancellation after one", err, seen)
	}
}

func TestExpectDeadlineAfterSkip(t *testing.T) {
	u := &UA{inbox: make(chan Incoming, 2), known: map[string]bool{"call": true}}
	ringing := &sip.Message{StartLine: "SIP/2.0 180 Ringing"}
	ringing.Add("Call-ID", "call")
	ok := &sip.Message{StartLine: "SIP/2.0 200 OK"}
	ok.Add("Call-ID", "call")
	u.inbox <- Incoming{Msg: ringing}
	u.opts.OnEvent = func(ev Event) {
		if ev.Kind == Skipped {
			u.opts.OnEvent = nil
			// More messages arrive after the deadline, while logging the 180.
			time.Sleep(10 * time.Millisecond)
			u.inbox <- Incoming{Msg: ringing, At: time.Now()}
			u.inbox <- Incoming{Msg: ok, At: time.Now()}
		}
	}
	spec := Spec{Want: []string{"200"}, Skip: []string{"180"}, Timeout: time.Millisecond}
	if _, err := u.Expect(t.Context(), spec); err == nil || err.Error() != "expect 200: timeout after 1 ms" {
		t.Fatalf("want timeout after the 180, got %v", err)
	}
	// A zero-timeout poll still sees the queued answer behind the 180.
	spec.Timeout = 0
	if got, err := u.Expect(t.Context(), spec); err != nil || got.Msg != ok {
		t.Errorf("queued 200 lost after timeout: %v", err)
	}
}

func TestExpectNoneOnlyChecksInitialQueueAtZero(t *testing.T) {
	u := &UA{inbox: make(chan Incoming, 2), known: map[string]bool{"call": true}}
	stray := &sip.Message{StartLine: "SIP/2.0 200 OK"}
	ok := stray.Clone()
	ok.Add("Call-ID", "call")
	u.inbox <- Incoming{Msg: stray}
	u.opts.OnEvent = func(ev Event) {
		if ev.Kind == Stray {
			u.inbox <- Incoming{Msg: ok, At: time.Now()}
		}
	}
	if err := u.ExpectNone(t.Context(), 0); err != nil {
		t.Fatalf("message arrived after the poll started: %v", err)
	}
	if err := u.ExpectNone(t.Context(), 0); err == nil {
		t.Error("second poll missed the queued message")
	}
}

func TestStrayAndRetransmission(t *testing.T) {
	var log events
	alice, bob := pair(t, &log)

	// A response for a dialog bob never saw is stray.
	stray := sip.NewResponse(request(t, alice, "INVITE", 1, ""), 200, "", "x")
	stray.Set("Call-ID", "unknown")
	if _, err := alice.Send(stray.Bytes(), stray, bob.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	// The same INVITE twice: the copy is a retransmission.
	inv := request(t, alice, "INVITE", 1, "")
	send(t, alice, inv)
	send(t, alice, inv)
	expect(t, bob, Spec{Want: []string{"INVITE"}})
	if _, err := bob.Expect(t.Context(), Spec{Want: []string{"INVITE"}, Timeout: 100 * time.Millisecond}); err == nil {
		t.Error("the retransmitted INVITE must not reach Expect")
	}
	if log.count(Stray) != 1 || log.count(Retransmission) != 1 {
		t.Errorf("stray %d, retransmission %d, want 1 and 1", log.count(Stray), log.count(Retransmission))
	}
}

func TestLateCancelIsStray(t *testing.T) {
	var log events
	alice, bob := pair(t, &log)

	// A CANCEL from an earlier run: no To tag, but its INVITE never came here.
	late := request(t, alice, "CANCEL", 1, "")
	late.Set("Call-ID", "earlier-run")
	send(t, alice, late)
	// This test's own CANCEL, after its INVITE, is part of the test.
	send(t, alice, request(t, alice, "INVITE", 1, ""))
	send(t, alice, request(t, alice, "CANCEL", 1, ""))
	expect(t, bob, Spec{Want: []string{"INVITE"}})
	expect(t, bob, Spec{Want: []string{"CANCEL"}})
	if log.count(Stray) != 1 {
		t.Errorf("stray %d, want 1 (the late CANCEL)", log.count(Stray))
	}
}

func TestOldCallIDsAreStray(t *testing.T) {
	var log events
	bob, err := New(Options{Name: "bob", Bind: "127.0.0.1:0", OldCallIDs: map[string]bool{"old": true}, OnEvent: log.add})
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Close()
	alice, err := New(Options{Name: "alice", Bind: "127.0.0.1:0", Remote: bob.LocalAddr().String()})
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Close()

	inv := request(t, alice, "INVITE", 1, "")
	inv.Set("Call-ID", "old")
	send(t, alice, inv)
	if _, err := bob.Expect(t.Context(), Spec{Want: []string{"INVITE"}, Timeout: 100 * time.Millisecond}); err == nil {
		t.Error("an INVITE from an earlier test file must be stray")
	}
}

func TestAutoOptions(t *testing.T) {
	var log events
	alice, _ := pair(t, &log)
	send(t, alice, request(t, alice, "OPTIONS", 1, ""))
	expect(t, alice, Spec{Want: []string{"200"}, Method: "OPTIONS"})
	if log.count(AutoAnswered) != 1 {
		t.Error("bob must answer OPTIONS by himself")
	}
}

func TestSkipping100relFails(t *testing.T) {
	var log events
	alice, bob := pair(t, &log)
	send(t, alice, request(t, alice, "INVITE", 1, ""))
	inv := expect(t, bob, Spec{Want: []string{"INVITE"}})
	resp := sip.NewResponse(inv, 183, "", bob.Tag())
	resp.Set("Require", "100rel")
	resp.Set("RSeq", "1")
	resp.Set("Content-Length", "0")
	send(t, bob, resp)
	_, err := alice.Expect(t.Context(), Spec{Want: []string{"200"}, Skip: []string{"183"}, Timeout: time.Second})
	if err == nil || !strings.Contains(err.Error(), "100rel") {
		t.Errorf("want a 100rel error, got %v", err)
	}
}

func TestAddresses(t *testing.T) {
	a, err := New(Options{Name: "a", Bind: ":0", Remote: "127.0.0.1:5999"})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if got := a.LocalAddr().Addr().String(); got != "127.0.0.1" {
		t.Errorf("local IP %s, want the route to the remote (127.0.0.1)", got)
	}
	b, err := New(Options{Name: "b", Bind: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if _, err := b.Destination(request(t, b, "BYE", 1, "")); err == nil || !strings.Contains(err.Error(), "no remote") {
		t.Errorf("a request without a remote must fail clearly, got %v", err)
	}
	if _, err := New(Options{Name: "c", Remote: "example.com:5060"}); err == nil {
		t.Error("a non-IP remote must be refused")
	}
	d, err := New(Options{Name: "d", Bind: "127.0.0.1", Remote: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if got := d.Remote().String(); got != "127.0.0.1:5060" {
		t.Errorf("remote %s, want port 5060 by default", got)
	}
}
