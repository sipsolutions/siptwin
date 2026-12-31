package gen

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sipsolutions/siptwin/internal/capture"
	"github.com/sipsolutions/siptwin/internal/rtp"
	"github.com/sipsolutions/siptwin/internal/runner"
	"github.com/sipsolutions/siptwin/internal/sdp"
	"github.com/sipsolutions/siptwin/internal/sip"
)

// leg is one leg of a call: the address of the endpoint that tests the
// SUT, and the SUT's address on that leg, as in the capture.
type leg struct{ test, sut string }

// replayLeg is the SIP traffic recorded on one leg of a replay.
type replayLeg []Message

// find selects a message by CSeq and status (zero for a request).
func (leg replayLeg) find(t *testing.T, cseq string, status int) Message {
	t.Helper()
	for _, m := range leg {
		if m.SIP.Get("CSeq") == cseq && m.SIP.StatusCode() == status {
			return m
		}
	}
	t.Fatalf("no message with CSeq %q and status %d", cseq, status)
	return Message{}
}

// legLadder selects one leg and describes its messages as (direction,
// method or status, CSeq) lines, which stay the same from run to run.
func legLadder(msgs []Message, test, sut string) ([]string, []Message) {
	var lines []string
	var leg []Message
	for _, m := range msgs {
		direction := ""
		switch {
		case m.Src.String() == test && m.Dst.String() == sut:
			direction = "test->sut"
		case m.Src.String() == sut && m.Dst.String() == test:
			direction = "sut->test"
		default:
			continue
		}
		kind := m.SIP.Method()
		if kind == "" {
			kind = strconv.Itoa(m.SIP.StatusCode())
		}
		n, method := m.SIP.CSeq()
		lines = append(lines, fmt.Sprintf("%s %s (CSeq %d %s)", direction, kind, n, method))
		leg = append(leg, m)
	}
	return lines, leg
}

// exchange lets the two scripts use free ports and exchange addresses in
// UA creation order. Each socket stays bound for the whole call.
func exchange(ctx context.Context, send, receive chan netip.AddrPort) func(netip.AddrPort) netip.AddrPort {
	return func(local netip.AddrPort) netip.AddrPort {
		send <- local
		select {
		case peer := <-receive:
			return peer
		case <-ctx.Done():
			return netip.AddrPort{}
		}
	}
}

// playBothSides generates two scenarios from one capture: the test of the
// SUT, and the SUT's own twin. It runs them against each other on
// localhost, checks the ladder and returns each leg's SIP and the full capture.
// legs are listed in order of first appearance, so leg i is played by
// uaNames[i] on both sides.
func playBothSides(t *testing.T, ladder []packet, legs []leg) ([]replayLeg, []capture.Datagram) {
	t.Helper()
	original := ladderDatagrams(ladder)

	// The test's SUT is the SUT side of every leg; the twin's SUT is every
	// other SIP endpoint, so hops beyond the SUT stay out of both.
	isSUT := map[string]bool{}
	var testSUT, twinSUT []string
	for _, l := range legs {
		isSUT[l.sut] = true
		testSUT = append(testSUT, l.sut)
	}
	for _, p := range ladder {
		for _, addr := range []string{p.src, p.dst} {
			if strings.Contains(p.text, "SIP/2.0") && !isSUT[addr] && !slices.Contains(twinSUT, addr) {
				twinSUT = append(twinSUT, addr)
			}
		}
	}

	dir := t.TempDir()
	files := map[string]string{}
	for side, sutAddrs := range map[string][]string{"test": testSUT, "twin": twinSUT} {
		code, media, err := Generate(original, Options{SUT: sutAddrs, Source: "ladder.pcap", Media: side})
		if err != nil {
			t.Fatal(err)
		}
		files[side] = filepath.Join(dir, side+".lua")
		if err := os.WriteFile(files[side], []byte(code), 0o644); err != nil {
			t.Fatal(err)
		}
		for name, datagrams := range media {
			if err := capture.Write(filepath.Join(dir, name), datagrams); err != nil {
				t.Fatal(err)
			}
		}
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pcapPath := filepath.Join(dir, "run.pcap")
	w, err := capture.Create(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	var twinLog, testLog bytes.Buffer
	vars := map[string]string{"password": "secret", "a": "127.0.0.1:0", "b": "127.0.0.1:0", "sut": "127.0.0.1"}
	testAddr, twinAddr := make(chan netip.AddrPort, len(legs)), make(chan netip.AddrPort, len(legs))
	twinDone := make(chan runner.Result, 1)
	go func() {
		twin := runner.New(runner.Options{Vars: vars, Log: &twinLog, OnBind: exchange(ctx, twinAddr, testAddr)})
		twinDone <- twin.Run(ctx, files["twin"])
	}()

	var bound []leg
	pair := exchange(ctx, testAddr, twinAddr)
	test := runner.New(runner.Options{
		Vars: vars, Log: &testLog, TapUDP: w.TapUDP,
		OnBind: func(local netip.AddrPort) netip.AddrPort {
			peer := pair(local)
			bound = append(bound, leg{local.String(), peer.String()})
			return peer
		},
	})
	testRes := test.Run(ctx, files["test"])
	twinRes := <-twinDone
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if testRes.Status != runner.Pass || twinRes.Status != runner.Pass {
		t.Fatalf("test %s, twin %s\ntest log:\n%s\ntwin log:\n%s", testRes.Status, twinRes.Status, testLog.String(), twinLog.String())
	}

	ran, err := capture.ReadUDP(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(bound) != len(legs) {
		t.Fatalf("bound %d legs, expected %d", len(bound), len(legs))
	}
	captured, replayed := Extract(original), Extract(ran)
	var calls []replayLeg
	for i, l := range legs {
		want, _ := legLadder(captured, l.test, l.sut)
		got, call := legLadder(replayed, bound[i].test, bound[i].sut)
		if len(want) == 0 || !slices.Equal(got, want) {
			t.Fatalf("leg %d: the run differs from the capture:\n got %q\nwant %q", i+1, got, want)
		}
		calls = append(calls, call)
	}
	// Allow packets already in flight, then require silence during the
	// generated quiet ending.
	last := replayed[len(replayed)-1]
	for _, d := range ran {
		if d.Time.Sub(last.Time) > 100*time.Millisecond && len(d.Payload) >= 12 && d.Payload[0]>>6 == 2 {
			t.Fatalf("frame %d: RTP from %s to %s continued after the call ended", d.Frame, d.Src, d.Dst)
		}
	}
	return calls, ran
}

// checkDialogRequest checks a request sent by the caller in the dialog
// established by a provisional or successful INVITE response.
func checkDialogRequest(t *testing.T, resp, req *sip.Message) {
	t.Helper()
	if resp.ToTag() == "" || req.CallID() != resp.CallID() || req.FromTag() != resp.FromTag() || req.ToTag() != resp.ToTag() {
		t.Errorf("%s does not follow the dialog of %s", req.Method(), resp.Summary())
	}
	if req.RequestURI() != resp.ContactURI() || !slices.Equal(req.Values("Route"), resp.RouteSet()) {
		t.Errorf("%s: URI %q and Route %v, want %q and %v", req.Method(), req.RequestURI(), req.Values("Route"), resp.ContactURI(), resp.RouteSet())
	}
}

// checkACK checks the transaction and dialog of the replayed ACK.
func checkACK(t *testing.T, invite, final, ack *sip.Message) {
	t.Helper()
	if invite.CallID() == "" || invite.FromTag() == "" || invite.Branch() == "" {
		t.Fatal("INVITE needs a Call-ID, From tag and branch")
	}
	if invite.TxKey() != final.TxKey() || invite.FromTag() != final.FromTag() || ack.Get("To") != final.Get("To") {
		t.Errorf("%s and ACK do not match the INVITE", final.Summary())
	}
	if final.StatusCode() < 300 {
		checkDialogRequest(t, final, ack)
		if ack.Branch() == "" || ack.Branch() == invite.Branch() {
			t.Error("ACK of a 2xx needs a fresh branch")
		}
	} else if ack.Branch() != invite.Branch() || ack.RequestURI() != invite.RequestURI() ||
		ack.CallID() != invite.CallID() || ack.FromTag() != invite.FromTag() {
		t.Error("ACK of a failure must reuse the INVITE transaction")
	}
}

// checkPRACK checks the dialog and reliable response acknowledged by PRACK.
func checkPRACK(t *testing.T, resp, prack *sip.Message) {
	t.Helper()
	checkDialogRequest(t, resp, prack)
	want := resp.Get("RSeq") + " " + resp.Get("CSeq")
	if got := prack.Get("RAck"); got != want {
		t.Errorf("RAck %q, want %q", got, want)
	}
}

// audioAddr returns the address advertised by m for the stream that
// both sides accepted.
func audioAddr(t *testing.T, m, other Message) netip.AddrPort {
	t.Helper()
	desc := sdp.Parse(string(m.SIP.Body))
	audio, _, _ := desc.AudioWith(sdp.Parse(string(other.SIP.Body)))
	if audio == nil {
		t.Fatalf("frames %d and %d: no common G.711 audio", m.Frame, other.Frame)
	}
	addr, err := netip.ParseAddrPort(fmt.Sprintf("%s:%d", desc.Connection(audio), audio.Port()))
	if err != nil || !addr.Addr().IsLoopback() {
		t.Fatalf("frame %d: expected loopback audio, got %v (%v)", m.Frame, addr, err)
	}
	return addr
}

// checkRTP requires packets in both directions between the live SDP
// addresses, after the answer and before the call ends.
func checkRTP(t *testing.T, ran []capture.Datagram, offer, answer, end Message, pt byte) {
	t.Helper()
	a, b := audioAddr(t, offer, answer), audioAddr(t, answer, offer)
	var forward, reverse int
	for _, d := range ran {
		if d.Frame <= answer.Frame || d.Frame >= end.Frame {
			continue
		}
		switch {
		case d.Src == a && d.Dst == b:
			forward++
		case d.Src == b && d.Dst == a:
			reverse++
		default:
			continue
		}
		if len(d.Payload) < 12 || d.Payload[0]>>6 != 2 || d.Payload[1]&0x7f != pt {
			t.Fatalf("frame %d: expected RTP payload type %d from %s to %s", d.Frame, pt, d.Src, d.Dst)
		}
	}
	if forward == 0 || reverse == 0 {
		t.Errorf("between frames %d and %d: %s -> %s got %d RTP packets, reverse got %d", answer.Frame, end.Frame, a, b, forward, reverse)
	}
}

// TestReplay checks the SIP and RTP traffic of generated scenarios on loopback.
func TestReplay(t *testing.T) {
	if testing.Short() {
		t.Skip("replays calls at capture timing")
	}
	t.Run("answered call", func(t *testing.T) {
		calls, ran := playBothSides(t, basicCall, []leg{{test: alice, sut: sut}})
		leg := calls[0]
		invite, ok := leg.find(t, "1 INVITE", 0), leg.find(t, "1 INVITE", 200)
		bye := leg.find(t, "2 BYE", 0)
		if len(ok.SIP.RouteSet()) == 0 {
			t.Error("the 200 must retain the proxy's Record-Route")
		}
		checkACK(t, invite.SIP, ok.SIP, leg.find(t, "1 ACK", 0).SIP)
		checkDialogRequest(t, ok.SIP, bye.SIP)
		checkRTP(t, ran, invite, ok, bye, rtp.PCMU)
		from := audioAddr(t, invite, ok)
		var sent []capture.Datagram
		for _, d := range ran {
			if d.Src == from {
				sent = append(sent, d)
			}
		}
		if len(sent) != 2 || string(sent[0].Payload) != aliceRTP1 || string(sent[1].Payload) != aliceRTP2 {
			t.Fatalf("A sent %d datagrams, want its 2 captured after the 200, as they were", len(sent))
		}
		if gap := sent[1].Time.Sub(sent[0].Time); gap < 390*time.Millisecond || gap > 410*time.Millisecond {
			t.Errorf("A's datagrams went %v apart, want the captured 400 ms", gap)
		}
	})
	t.Run("late offer", func(t *testing.T) {
		calls, ran := playBothSides(t, lateOffer, []leg{{test: alice, sut: sut}})
		leg := calls[0]
		ok, ack := leg.find(t, "1 INVITE", 200), leg.find(t, "1 ACK", 0)
		checkACK(t, leg.find(t, "1 INVITE", 0).SIP, ok.SIP, ack.SIP)
		checkRTP(t, ran, ok, ack, leg.find(t, "2 BYE", 0), rtp.PCMA)
	})
	t.Run("answer in PRACK", func(t *testing.T) {
		calls, ran := playBothSides(t, prackAnswer, []leg{{test: alice, sut: sut}})
		leg := calls[0]
		early, prack := leg.find(t, "1 INVITE", 183), leg.find(t, "2 PRACK", 0)
		busy := leg.find(t, "1 INVITE", 486)
		checkPRACK(t, early.SIP, prack.SIP)
		checkACK(t, leg.find(t, "1 INVITE", 0).SIP, busy.SIP, leg.find(t, "1 ACK", 0).SIP)
		checkRTP(t, ran, early, prack, busy, rtp.PCMU)
	})
	t.Run("digest challenge and PRACK", func(t *testing.T) {
		calls, ran := playBothSides(t, authenticatedCall, []leg{{test: alice, sut: sut}})
		leg := calls[0]
		invite, challenge := leg.find(t, "1 INVITE", 0).SIP, leg.find(t, "1 INVITE", 407).SIP
		retry := leg.find(t, "2 INVITE", 0)
		early, ok := leg.find(t, "2 INVITE", 183), leg.find(t, "2 INVITE", 200)
		if retry.SIP.CallID() != invite.CallID() || retry.SIP.FromTag() != invite.FromTag() || retry.SIP.Branch() == invite.Branch() {
			t.Error("the retry must keep the Call-ID and From tag and use a new branch")
		}
		checkACK(t, invite, challenge, leg.find(t, "1 ACK", 0).SIP)
		checkPRACK(t, early.SIP, leg.find(t, "3 PRACK", 0).SIP)
		checkACK(t, retry.SIP, ok.SIP, leg.find(t, "2 ACK", 0).SIP)
		checkRTP(t, ran, retry, early, ok, rtp.PCMU)
		values := retry.SIP.Values("Proxy-Authorization")
		if len(values) != 2 || !slices.Contains(values, edgeCredentials) {
			t.Error("the retry must keep the edge proxy's credentials alongside the SUT's")
		}
		if err := sip.Verify(retry.SIP, challenge, "alice", "secret"); err != nil {
			t.Errorf("credentials for the SUT: %v", err)
		}
	})
	t.Run("two legs with early media and cancellation", func(t *testing.T) {
		calls, ran := playBothSides(t, platform, []leg{
			{test: carrier, sut: b2buaA}, {test: proxy, sut: b2buaB},
		})
		first := checkCancelledCall(t, ran, calls[0], "4000", 183)
		second := checkCancelledCall(t, ran, calls[1], "77", 180)
		if first.CallID() == second.CallID() {
			t.Error("the two independent INVITEs must have distinct Call-IDs")
		}
	})
}

// checkCancelledCall checks early media and cancellation on one leg and
// returns its INVITE.
func checkCancelledCall(t *testing.T, ran []capture.Datagram, leg replayLeg, seq string, progress int) *sip.Message {
	t.Helper()
	invite := leg.find(t, seq+" INVITE", 0)
	early := leg.find(t, seq+" INVITE", progress)
	cancel := leg.find(t, seq+" CANCEL", 0)
	for _, name := range []string{"Call-ID", "From", "To"} {
		if cancel.SIP.Get(name) != invite.SIP.Get(name) {
			t.Errorf("CANCEL must retain the INVITE's %s", name)
		}
	}
	if cancel.SIP.Branch() != invite.SIP.Branch() || cancel.SIP.RequestURI() != invite.SIP.RequestURI() {
		t.Error("CANCEL must reuse the INVITE's branch and URI")
	}
	checkACK(t, invite.SIP, leg.find(t, seq+" INVITE", 487).SIP, leg.find(t, seq+" ACK", 0).SIP)
	checkRTP(t, ran, invite, early, cancel, rtp.PCMA)
	return invite.SIP
}
