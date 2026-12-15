package gen

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"siptwin/internal/capture"
	"siptwin/internal/runner"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return conn.LocalAddr().String()
}

// leg is one leg of a call: the address of the endpoint that tests the
// SUT, and the SUT's address on that leg, as in the capture.
type leg struct{ test, sut string }

// legLadder describes the messages of one leg as (direction, method or
// status, CSeq) lines, which stay the same from one run to the next.
func legLadder(msgs []Message, test, sut string) []string {
	var lines []string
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
	}
	return lines
}

// playBothSides generates two scenarios from one capture: the test of the
// SUT, and the SUT's own twin. It runs them against each other on
// localhost, checks the ladder leg by leg and returns the replayed messages.
// legs are listed in order of first appearance, so leg i is played by
// uaNames[i] on both sides.
func playBothSides(t *testing.T, ladder []packet, legs []leg) []Message {
	t.Helper()
	original := readLadder(t, ladder)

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
		os.WriteFile(files[side], []byte(code), 0o644)
	}

	// Every leg end gets its own localhost port.
	runAddr := map[string]string{}
	testVars, twinVars := map[string]string{"password": "secret"}, map[string]string{"password": "secret"}
	for i, l := range legs {
		runAddr[l.test], runAddr[l.sut] = freeAddr(t), freeAddr(t)
		name := uaNames[i]
		testVars[bindVar(name)], testVars[sutVar(name)] = runAddr[l.test], runAddr[l.sut]
		twinVars[bindVar(name)], twinVars[sutVar(name)] = runAddr[l.sut], runAddr[l.test]
	}

	pcapPath := filepath.Join(dir, "run.pcap")
	w, err := capture.Create(pcapPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var twinLog, testLog bytes.Buffer // read once both runs are over
	twinDone := make(chan runner.Result, 1)
	go func() {
		twinDone <- runner.New(runner.Options{Vars: twinVars, Log: &twinLog}).Run(ctx, files["twin"])
	}()
	time.Sleep(300 * time.Millisecond) // the twin binds before the test sends its first INVITE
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
	for i, l := range legs {
		want := legLadder(captured, l.test, l.sut)
		got := legLadder(replayed, runAddr[l.test], runAddr[l.sut])
		if len(want) == 0 || !slices.Equal(got, want) {
			t.Errorf("leg %d: the run differs from the capture:\n got %q\nwant %q", i+1, got, want)
		}
	}
	return replayed
}

func TestRoundTrip(t *testing.T) {
	if testing.Short() {
		t.Skip("plays a 2-second call")
	}
	playBothSides(t, basicCall, []leg{{test: alice, sut: sut}})
}

func TestRoundTripRecordRoute(t *testing.T) {
	if testing.Short() {
		t.Skip("plays a 1-second call")
	}
	// The 180 omits the INVITE's routes and the 487 echoes them.
	// Both differ from the default behavior of reply().
	ladder := slices.Clone(cancel)
	const routes = "Record-Route: <sip:first;lr>\nRecord-Route: <sip:second;lr>\n"
	for i, p := range ladder {
		if strings.HasPrefix(p.text, "INVITE ") || strings.HasPrefix(p.text, "SIP/2.0 487 ") {
			ladder[i].text = strings.Replace(p.text, "From:", routes+"From:", 1)
		}
	}
	for _, m := range playBothSides(t, ladder, []leg{{test: alice, sut: sut}}) {
		switch m.SIP.StatusCode() {
		case 180:
			if got := m.SIP.Values("Record-Route"); len(got) != 0 {
				t.Errorf("180 has unexpected Record-Route %v", got)
			}
		case 487:
			want := []string{"<sip:first;lr>", "<sip:second;lr>"}
			if got := m.SIP.Values("Record-Route"); !slices.Equal(got, want) {
				t.Errorf("487 Record-Route = %v, want %v", got, want)
			}
		}
	}
}

// TestRoundTripAuth plays a call that the SUT challenges with a 407: the
// twin sends the captured challenge, and the test answers it.
func TestRoundTripAuth(t *testing.T) {
	if testing.Short() {
		t.Skip("plays a 2-second call")
	}
	playBothSides(t, auth, []leg{{test: alice, sut: sut}})
}

// TestRoundTripPrack plays a call whose reliable 183 the test acknowledges
// with a PRACK.
func TestRoundTripPrack(t *testing.T) {
	if testing.Short() {
		t.Skip("plays a 1-second call")
	}
	playBothSides(t, prack, []leg{{test: alice, sut: sut}})
}

// TestRoundTripTwoLegs plays a B2BUA's twin, with its two profiles, against
// the test of that B2BUA.
func TestRoundTripTwoLegs(t *testing.T) {
	if testing.Short() {
		t.Skip("plays a 1.5-second call")
	}
	playBothSides(t, platform, []leg{{test: carrier, sut: b2buaA}, {test: proxy, sut: b2buaB}})
}
