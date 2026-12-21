package rtp

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"
)

var loopback = netip.MustParseAddr("127.0.0.1")

func newSession(t *testing.T, tap func(time.Time, netip.AddrPort, netip.AddrPort, []byte)) *Session {
	t.Helper()
	s, err := New(Options{Bind: loopback, LocalIP: loopback, Tap: tap})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func TestStartRetargets(t *testing.T) {
	a := newSession(t, nil)
	b := newSession(t, nil)
	c := newSession(t, nil)
	a.Start(netip.AddrPortFrom(loopback, uint16(b.Port())), PCMU, 0, Tone)
	time.Sleep(100 * time.Millisecond)
	a.Start(netip.AddrPortFrom(loopback, uint16(c.Port())), PCMU, 0, Tone)
	time.Sleep(100 * time.Millisecond)
	a.Stop()
	if b.Stats().Received == 0 || c.Stats().Received == 0 {
		t.Errorf("b received %d, c received %d: Start must retarget", b.Stats().Received, c.Stats().Received)
	}
}

func TestDTMF(t *testing.T) {
	var mu sync.Mutex
	var sent [][]byte
	a := newSession(t, func(_ time.Time, _, _ netip.AddrPort, b []byte) {
		mu.Lock()
		sent = append(sent, b)
		mu.Unlock()
	})
	b := newSession(t, nil)
	a.Start(netip.AddrPortFrom(loopback, uint16(b.Port())), PCMU, 101, Silence)
	time.Sleep(50 * time.Millisecond)
	done, err := a.DTMF("1#", 60*time.Millisecond, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("DTMF did not end")
	}
	time.Sleep(50 * time.Millisecond)
	a.Stop()

	// From the audio before the first event to the audio after the last:
	// each digit lasts 3 ticks, its end is sent 3 times, and the 100 ms
	// pause has 3 ticks of audio. "@n" is the timestamp, n ticks after the
	// first event: an event keeps its first timestamp, and the clock runs
	// during the events.
	want := []string{
		"audio @-1",
		"1 160 marker @0", "1 320 @0", "1 480 end @0", "1 480 end @0", "1 480 end @0",
		"audio @5", "audio @6", "audio @7",
		"11 160 marker @8", "11 320 @8", "11 480 end @8", "11 480 end @8", "11 480 end @8",
		"audio @13",
	}
	mu.Lock()
	defer mu.Unlock()
	first := slices.IndexFunc(sent, func(p []byte) bool { return p[1]&0x7F == 101 }) - 1
	if first < 0 || len(sent) < first+len(want) {
		t.Fatalf("%d packets, the first event at %d", len(sent), first+1)
	}
	start := binary.BigEndian.Uint32(sent[first+1][4:])
	seq := binary.BigEndian.Uint16(sent[first][2:])
	for i, p := range sent[first : first+len(want)] {
		if got := describe(p, start); got != want[i] {
			t.Errorf("packet %d: %q, want %q", i, got, want[i])
		}
		if got := binary.BigEndian.Uint16(p[2:]); got != seq {
			t.Errorf("packet %d: sequence number %d, want %d", i, got, seq)
		}
		seq++
	}
}

func TestReceiveDTMF(t *testing.T) {
	event := func(ssrc, timestamp uint32, code byte) packet {
		return packet{ssrc: ssrc, timestamp: timestamp, payload: eventPayload(code, true, 320)}
	}
	for _, c := range []struct {
		name    string
		packets []packet
		want    string
	}{
		{"empty", []packet{{}}, ""},
		{"partial report", []packet{{payload: append(eventPayload(5, true, 320), 3)}}, ""},
		{"zero duration", []packet{{payload: eventPayload(5, true, 0)}}, ""},
		{"reordered", []packet{event(1, 960, 2), event(1, 0, 1)}, "12"},
		{"late middle digit", []packet{event(1, 0, 1), event(1, 1920, 3), event(1, 960, 2)}, "123"},
		{"late duplicate", []packet{event(1, 0, 1), event(1, 960, 2), event(1, 0, 1)}, "12"},
		{"timestamp wrap", []packet{event(1, 480, 2), event(1, 1<<32-480, 1)}, "12"},
		{"independent sources", []packet{event(1, 960, 1), event(2, 0, 2), event(2, 960, 3)}, "123"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var s Session
			for _, p := range c.packets {
				s.receiveEventLocked(p)
			}
			if got := s.Stats().Digits; got != c.want {
				t.Errorf("got digits %q, want %q", got, c.want)
			}
		})
	}
}

// describe describes an RTP packet as TestDTMF lists them: "audio" or the
// event code and duration, the E and marker bits, and the timestamp in
// ticks from start.
func describe(p []byte, start uint32) string {
	var text string
	switch p[1] & 0x7F {
	case PCMU:
		text = "audio"
	case 101:
		text = fmt.Sprintf("%d %d", p[12], binary.BigEndian.Uint16(p[14:]))
		if p[13]&0x80 != 0 {
			text += " end"
		}
	default:
		text = fmt.Sprintf("payload type %d", p[1]&0x7F)
	}
	if p[1]&0x80 != 0 {
		text += " marker"
	}
	ts := int32(binary.BigEndian.Uint32(p[4:]) - start)
	return fmt.Sprintf("%s @%d", text, ts/samplesPerPacket)
}

func TestLossCounting(t *testing.T) {
	cases := []struct {
		name string
		seqs []uint16
		lost uint64
	}{
		{"none", []uint16{1, 2, 3, 4}, 0},
		{"one missing", []uint16{1, 2, 4, 5}, 1},
		{"wrap around", []uint16{65534, 65535, 0, 1}, 0},
		{"missing across the wrap", []uint16{65534, 0, 1}, 1},
		{"reordered", []uint16{1, 3, 2, 4}, 0},
		{"duplicate", []uint16{1, 2, 2, 3}, 0},
	}
	for _, c := range cases {
		st := &stream{}
		for _, seq := range c.seqs {
			st.update(seq)
		}
		if got := st.lost(); got != c.lost {
			t.Errorf("%s: lost %d, want %d", c.name, got, c.lost)
		}
	}
}
