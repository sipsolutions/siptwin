package gen

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"siptwin/internal/capture"
	"siptwin/internal/rtp"
	"siptwin/internal/runner"
	"siptwin/internal/sdp"
	"siptwin/internal/sip"
)

// leg is one leg of a call: the address of the endpoint that tests the
// SUT, and the SUT's address on that leg, as in the capture.
type leg struct{ test, sut string }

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

// startTwin runs the SUT side until all n UAs are listening. It returns
// the variables for the test side and the twin's eventual result.
func startTwin(t *testing.T, ctx context.Context, file string, n int, log *bytes.Buffer) (map[string]string, <-chan runner.Result) {
	t.Helper()
	// Reserve the test's addresses while the twin binds its SIP and RTP
	// sockets. The twin needs these addresses as its remotes up front.
	testVars, twinVars := map[string]string{"password": "secret"}, map[string]string{"password": "secret"}
	for i := range n {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		name := uaNames[i]
		testVars[bindVar(name)] = conn.LocalAddr().String()
		twinVars[bindVar(name)] = "127.0.0.1:0"
		twinVars[sutVar(name)] = testVars[bindVar(name)]
	}

	ready := make(chan netip.AddrPort, n)
	twinDone := make(chan runner.Result, 1)
	go func() {
		twin := runner.New(runner.Options{
			Vars:   twinVars,
			Log:    log,
			OnBind: func(addr netip.AddrPort) { ready <- addr },
		})
		twinDone <- twin.Run(ctx, file)
		close(ready)
	}()
	for i := range n {
		addr, ok := <-ready
		if !ok {
			t.Fatalf("twin stopped before binding %s:\n%s", uaNames[i], log.String())
		}
		testVars[sutVar(uaNames[i])] = addr.String()
	}
	return testVars, twinDone
}

// playBothSides generates two scenarios from one capture: the test of the
// SUT, and the SUT's own twin. It runs them against each other on
// localhost, checks the ladder and returns each leg's SIP and the full capture.
// legs are listed in order of first appearance, so leg i is played by
// uaNames[i] on both sides.
func playBothSides(t *testing.T, ladder []packet, legs []leg) ([][]Message, []capture.Datagram) {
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
		code, err := Generate(original, Options{SUT: sutAddrs, Source: "ladder.pcap"})
		if err != nil {
			t.Fatal(err)
		}
		files[side] = filepath.Join(dir, side+".lua")
		if err := os.WriteFile(files[side], []byte(code), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var twinLog, testLog bytes.Buffer // read once both runs are over
	testVars, twinDone := startTwin(t, ctx, files["twin"], len(legs), &twinLog)

	pcapPath := filepath.Join(dir, "run.pcap")
	w, err := capture.Create(pcapPath)
	if err != nil {
		cancel()
		<-twinDone
		t.Fatal(err)
	}
	testRes := runner.New(runner.Options{Vars: testVars, Log: &testLog, Tap: w.Tap}).Run(ctx, files["test"])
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
	captured, replayed := Extract(original), Extract(ran)
	var calls [][]Message
	for i, l := range legs {
		want, _ := legLadder(captured, l.test, l.sut)
		name := uaNames[i]
		got, call := legLadder(replayed, testVars[bindVar(name)], testVars[sutVar(name)])
		if len(want) == 0 || !slices.Equal(got, want) {
			t.Fatalf("leg %d: the run differs from the capture:\n got %q\nwant %q", i+1, got, want)
		}
		calls = append(calls, call)
	}
	// Allow packets already in flight, then require silence during the
	// generated expect_none waits on both sides.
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
	audio, _ := desc.AudioWith(sdp.Parse(string(other.SIP.Body)))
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
		m := calls[0]
		// INVITE, 100, 180, 200, ACK, BYE, 200.
		if len(m[3].SIP.RouteSet()) == 0 {
			t.Error("the 200 must retain the proxy's Record-Route")
		}
		checkACK(t, m[0].SIP, m[3].SIP, m[4].SIP)
		checkDialogRequest(t, m[3].SIP, m[5].SIP)
		checkRTP(t, ran, m[0], m[3], m[5], rtp.PCMU)
	})
	t.Run("late offer", func(t *testing.T) {
		calls, ran := playBothSides(t, lateOffer, []leg{{test: alice, sut: sut}})
		m := calls[0]
		// INVITE, 200 with offer, ACK with answer, BYE, 200.
		checkACK(t, m[0].SIP, m[1].SIP, m[2].SIP)
		checkRTP(t, ran, m[1], m[2], m[3], rtp.PCMA)
	})
	t.Run("answer in PRACK", func(t *testing.T) {
		calls, ran := playBothSides(t, prackAnswer, []leg{{test: alice, sut: sut}})
		m := calls[0]
		// INVITE, 183 with offer, PRACK with answer, 200, 486, ACK.
		checkPRACK(t, m[1].SIP, m[2].SIP)
		checkACK(t, m[0].SIP, m[4].SIP, m[5].SIP)
		checkRTP(t, ran, m[1], m[2], m[4], rtp.PCMU)
	})
	t.Run("digest challenge and PRACK", func(t *testing.T) {
		calls, ran := playBothSides(t, authenticatedCall, []leg{{test: alice, sut: sut}})
		m := calls[0]
		// INVITE, 407, ACK, INVITE, 183, PRACK, 200, 200, ACK, BYE, 200.
		challenge, retry := m[1].SIP, m[3].SIP
		invite := m[0].SIP
		if retry.CallID() != invite.CallID() || retry.FromTag() != invite.FromTag() || retry.Branch() == invite.Branch() {
			t.Error("the retry must keep the Call-ID and From tag and use a new branch")
		}
		checkACK(t, invite, challenge, m[2].SIP)
		checkPRACK(t, m[4].SIP, m[5].SIP)
		checkACK(t, retry, m[7].SIP, m[8].SIP)
		checkRTP(t, ran, m[3], m[4], m[7], rtp.PCMU)
		values := retry.Values("Proxy-Authorization")
		if len(values) != 2 || !slices.Contains(values, edgeCredentials) {
			t.Error("the retry must keep the edge proxy's credentials alongside the SUT's")
		}
		if err := sip.Verify(retry, challenge, "alice", "secret"); err != nil {
			t.Errorf("credentials for the SUT: %v", err)
		}
	})
	t.Run("two legs with early media and cancellation", func(t *testing.T) {
		calls, ran := playBothSides(t, platform, []leg{
			{test: carrier, sut: b2buaA}, {test: proxy, sut: b2buaB},
		})
		if calls[0][0].SIP.CallID() == calls[1][0].SIP.CallID() {
			t.Error("the two independent INVITEs must have distinct Call-IDs")
		}
		for _, m := range calls {
			// Each leg ends with CANCEL, 200, 487, ACK.
			n := len(m)
			invite, cancel := m[0].SIP, m[n-4].SIP
			if cancel.CallID() != invite.CallID() || cancel.Branch() != invite.Branch() || cancel.RequestURI() != invite.RequestURI() ||
				cancel.Get("From") != invite.Get("From") || cancel.Get("To") != invite.Get("To") {
				t.Error("CANCEL must follow its INVITE on the same branch")
			}
			checkACK(t, invite, m[n-2].SIP, m[n-1].SIP)
			checkRTP(t, ran, m[0], m[n-5], m[n-4], rtp.PCMA)
		}
	})
}
