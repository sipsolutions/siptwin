package rtp

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"
)

var loopback = netip.MustParseAddr("127.0.0.1")

// newSession starts an RTP sender on loopback.
func newSession(t *testing.T) *Session {
	t.Helper()
	s, err := New(Options{Bind: loopback, LocalIP: loopback})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

// receiver returns a UDP destination and a bounded read of its next packet.
func receiver(t *testing.T) (netip.AddrPort, func() []byte) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn.LocalAddr().(*net.UDPAddr).AddrPort(), func() []byte {
		t.Helper()
		buf := make([]byte, 1500)
		n, err := conn.Read(buf)
		if err != nil || n < 12 {
			t.Fatalf("expected RTP, read %d bytes: %v", n, err)
		}
		return buf[:n]
	}
}

// TestStartRetargets waits for a packet at each negotiated destination.
func TestStartRetargets(t *testing.T) {
	a := newSession(t)
	b, receiveB := receiver(t)
	c, receiveC := receiver(t)
	a.Start(b, PCMU, 0, Tone)
	receiveB()
	a.Start(c, PCMU, 0, Tone)
	receiveC()
	a.Stop()
}

// TestDTMF checks the packets on the wire, including the surrounding audio.
func TestDTMF(t *testing.T) {
	a := newSession(t)
	b, receive := receiver(t)
	a.Start(b, PCMU, 101, Silence)
	receive() // The first audio packet marks the start of the talkspurt.
	before := receive()
	done, err := a.DTMF("1#", 60*time.Millisecond, 100*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("DTMF did not end")
	}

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
	first := receive()
	for first[1]&0x7f == PCMU {
		before, first = first, receive()
	}
	packets := [][]byte{before, first}
	for len(packets) < len(want) {
		packets = append(packets, receive())
	}
	a.Stop()
	start := binary.BigEndian.Uint32(first[4:])
	seq := binary.BigEndian.Uint16(before[2:])
	for i, p := range packets {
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
