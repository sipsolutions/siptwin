package ua

import (
	"net"
	"testing"
	"time"

	"siptwin/internal/sip"
)

// sut is a plain UDP socket that plays the SUT: it sees every datagram,
// copies included, and sends only what the test tells it to.
type sut struct {
	t    *testing.T
	conn *net.UDPConn
}

func newSUT(t *testing.T) *sut {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &sut{t: t, conn: conn}
}

// read returns the next datagram that comes within d, and when it came;
// nil when none came.
func (s *sut) read(d time.Duration) (*sip.Message, time.Time) {
	s.t.Helper()
	buf := make([]byte, 65536)
	s.conn.SetReadDeadline(time.Now().Add(d))
	n, err := s.conn.Read(buf)
	if err != nil {
		return nil, time.Time{}
	}
	m, err := sip.Parse(buf[:n])
	if err != nil {
		s.t.Fatal(err)
	}
	return m, time.Now()
}

// next returns the next datagram, which must be what: a method or a status.
func (s *sut) next(what string) *sip.Message {
	s.t.Helper()
	m, _ := s.read(time.Second)
	if m == nil {
		s.t.Fatalf("no %s came", what)
	}
	if key(m) != what {
		s.t.Fatalf("got %s, want %s", m.Summary(), what)
	}
	return m
}

// none checks that no datagram comes within d.
func (s *sut) none(d time.Duration, why string) {
	s.t.Helper()
	if m, _ := s.read(d); m != nil {
		s.t.Errorf("%s came: %s", m.Summary(), why)
	}
}

func (s *sut) send(m *sip.Message, ua *UA) {
	s.t.Helper()
	if _, err := s.conn.WriteToUDPAddrPort(m.Bytes(), ua.LocalAddr()); err != nil {
		s.t.Fatal(err)
	}
}

// response builds the SUT's response to req.
func response(req *sip.Message, code int) *sip.Message {
	resp := sip.NewResponse(req, code, "", "sut")
	resp.Set("Content-Length", "0")
	return resp
}

// newUA starts a UA whose remote is the SUT, with T1 = t1 and T2 = 4*t1.
func newUA(t *testing.T, s *sut, autoRetransmit bool, t1 time.Duration) (*UA, *events) {
	t.Helper()
	log := &events{}
	a, err := New(Options{Name: "alice", Bind: "127.0.0.1:0", Remote: s.conn.LocalAddr().String(),
		AutoRetransmit: autoRetransmit, T1: t1, T2: 4 * t1, NewID: counter("a"), OnEvent: log.add})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	return a, log
}

func TestRetransmitInvite(t *testing.T) {
	s := newSUT(t)
	alice, log := newUA(t, s, true, 20*time.Millisecond)
	start := time.Now()
	send(t, alice, request(t, alice, "INVITE", 1, ""))
	inv := s.next("INVITE")

	// The copies come T1, 2*T1 and 4*T1 apart: 20, 60 and 140 ms after
	// the INVITE.
	for _, due := range []time.Duration{20, 60, 140} {
		s.next("INVITE")
		if took := time.Since(start); took < due*time.Millisecond {
			t.Errorf("a copy came after %v, want %d ms", took, due)
		}
	}
	s.send(response(inv, 100), alice)
	s.none(400*time.Millisecond, "a response stops the repeats of an INVITE")

	if got := log.countRetransmitted(Sent); got != 3 {
		t.Errorf("%d sent events marked Retransmitted, want 3", got)
	}
}

func TestRetransmitNonInvite(t *testing.T) {
	s := newSUT(t)
	alice, _ := newUA(t, s, true, 20*time.Millisecond)
	start := time.Now()
	send(t, alice, request(t, alice, "BYE", 2, ";tag=x"))
	bye := s.next("BYE")

	// The interval stops growing at T2 (80 ms): the fifth copy comes after
	// 300 ms, where it would come after 620 ms without T2.
	for range 5 {
		s.next("BYE")
	}
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Errorf("five copies took %v: the interval must stop at T2", took)
	}
	s.send(response(bye, 100), alice)
	s.next("BYE")
	s.send(response(bye, 200), alice)
	s.none(300*time.Millisecond, "a final response stops the repeats of a BYE")
}

func TestRetransmitGivesUp(t *testing.T) {
	s := newSUT(t)
	alice, _ := newUA(t, s, true, 5*time.Millisecond)
	send(t, alice, request(t, alice, "INVITE", 1, ""))
	s.next("INVITE")

	// 64*T1 is 320 ms: copies at 5, 15, 35, 75, 155 and 315 ms, and none at
	// 635 ms.
	copies := 0
	for m, _ := s.read(400 * time.Millisecond); m != nil; m, _ = s.read(400 * time.Millisecond) {
		copies++
	}
	if copies < 4 || copies > 6 {
		t.Errorf("%d copies, want the repeats to stop after 64*T1 (6 copies)", copies)
	}
}

func TestRetransmitFinalResponse(t *testing.T) {
	s := newSUT(t)
	bob, _ := newUA(t, s, true, 20*time.Millisecond)
	inv := request(t, bob, "INVITE", 1, "")
	s.send(inv, bob)
	expect(t, bob, Spec{Want: []string{"INVITE"}})
	reply(t, bob, inv, 200)
	s.next("200")
	for range 3 {
		s.next("200")
	}
	s.send(request(t, bob, "ACK", 1, ";tag=sut"), bob)
	s.none(300*time.Millisecond, "the ACK stops the repeats of the 200")
}

func TestCopiesGetTheAnswerAgain(t *testing.T) {
	s := newSUT(t)

	// A copy of a request gets the last response again. T1 is long, so
	// the UA repeats nothing on its own here.
	bob, _ := newUA(t, s, true, time.Minute)
	inv := request(t, bob, "INVITE", 1, "")
	s.send(inv, bob)
	expect(t, bob, Spec{Want: []string{"INVITE"}})
	reply(t, bob, inv, 180)
	s.next("180")

	// A CANCEL shares the INVITE's Call-ID and CSeq number. Each copy
	// must still get the answer to its own method.
	cancel := sip.NewCancel(inv)
	s.send(cancel, bob)
	expect(t, bob, Spec{Want: []string{"CANCEL"}})
	reply(t, bob, cancel, 200)
	s.next("200")
	s.send(inv, bob)
	s.next("180")
	s.send(cancel, bob)
	s.next("200")

	// A copy of a final response gets the ACK again, and never reaches the
	// script.
	alice, _ := newUA(t, s, true, time.Minute)
	inv = request(t, alice, "INVITE", 1, "")
	send(t, alice, inv)
	s.next("INVITE")
	ok := response(inv, 200)
	s.send(ok, alice)
	expect(t, alice, Spec{Want: []string{"200"}})
	send(t, alice, request(t, alice, "ACK", 1, ";tag=sut"))
	s.next("ACK")
	s.send(ok, alice)
	s.next("ACK")
	if err := alice.ExpectNone(t.Context(), 100*time.Millisecond); err != nil {
		t.Error(err)
	}
}

func TestManualRetransmissions(t *testing.T) {
	s := newSUT(t)
	alice, log := newUA(t, s, false, 20*time.Millisecond)
	inv := request(t, alice, "INVITE", 1, "")
	send(t, alice, inv)
	s.next("INVITE")
	s.none(200*time.Millisecond, "AutoRetransmit is off, so the INVITE is sent once")

	// The SUT's copies reach the script, marked, and change no call.
	ok := response(inv, 200)
	s.send(ok, alice)
	s.send(ok, alice)
	for _, copied := range []bool{false, true} {
		r, err := alice.Expect(t.Context(), Spec{Want: []string{"200"}, Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if r.Retransmitted != copied {
			t.Errorf("Retransmitted is %v, want %v", r.Retransmitted, copied)
		}
	}
	if len(alice.calls) != 1 {
		t.Errorf("%d calls, want 1: a copy changes no call", len(alice.calls))
	}
	if got := log.countRetransmitted(Received); got != 1 {
		t.Errorf("%d received events marked Retransmitted, want 1", got)
	}
}

// countRetransmitted counts the events of a kind marked Retransmitted.
func (e *events) countRetransmitted(kind EventKind) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, ev := range e.list {
		if ev.Kind == kind && ev.Retransmitted {
			n++
		}
	}
	return n
}
