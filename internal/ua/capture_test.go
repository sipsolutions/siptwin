package ua

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"siptwin/internal/capture"
)

func TestCaptureRecordsRequestBeforeFastResponse(t *testing.T) {
	path := filepath.Join(t.TempDir(), "call.pcap")
	w, err := capture.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	peer := newSUT(t)
	remote := netip.MustParseAddrPort(peer.conn.LocalAddr().String())
	responseCaptured := make(chan struct{})
	var a *UA
	a, err = New(Options{Bind: "127.0.0.1:0", Remote: remote.String(),
		Tap: func(at time.Time, src, dst netip.AddrPort, datagram []byte) {
			if dst == remote {
				// Return a response while the request's capture is still pending.
				req := peer.next("OPTIONS")
				peer.send(response(req, 200), a)
				select {
				case <-responseCaptured:
				case <-time.After(100 * time.Millisecond):
				}
			}
			w.Tap(at, src, dst, datagram)
			if src == remote {
				close(responseCaptured)
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	if _, err := a.Send(nil, nil, netip.AddrPort{}); err == nil {
		t.Fatal("send to an invalid address succeeded")
	}
	send(t, a, request(t, a, "OPTIONS", 1, ""))
	expect(t, a, Spec{Want: []string{"200"}})
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	got, err := capture.ReadUDP(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d captured packets, want 2", len(got))
	}
	if got[0].Dst != remote || got[1].Src != remote {
		t.Fatal("response was recorded before its request")
	}
	if got[1].Time.Before(got[0].Time) {
		t.Errorf("response time %v precedes request time %v", got[1].Time, got[0].Time)
	}
}

// Every UA of a run taps the same pcap. A datagram alice sends to bob
// must be recorded before bob's copy, even when alice is slow to tap.
func TestCaptureOrdersAcrossUAs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "call.pcap")
	w, err := capture.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	bobGot := make(chan struct{})
	bob, err := New(Options{Name: "bob", Bind: "127.0.0.1:0",
		Tap: func(at time.Time, src, dst netip.AddrPort, datagram []byte) {
			w.Tap(at, src, dst, datagram)
			close(bobGot)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer bob.Close()
	alice, err := New(Options{Name: "alice", Bind: "127.0.0.1:0", Remote: bob.LocalAddr().String(),
		Tap: func(at time.Time, src, dst netip.AddrPort, datagram []byte) {
			// Give bob's reader the chance to record its copy first.
			select {
			case <-bobGot:
			case <-time.After(100 * time.Millisecond):
			}
			w.Tap(at, src, dst, datagram)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Close()

	send(t, alice, request(t, alice, "OPTIONS", 1, ""))
	<-bobGot
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	got, err := capture.ReadUDP(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d captured packets, want 2", len(got))
	}
	if got[0].Time.After(got[1].Time) {
		t.Errorf("bob's copy (%v) was recorded before alice's send (%v)", got[0].Time, got[1].Time)
	}
}
