package rtp

import (
	"encoding/binary"
	"fmt"
	"net"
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
	t.Cleanup(func() { s.Close() })
	if s.Port()%2 != 0 {
		t.Errorf("port %d is odd", s.Port())
	}
	return s
}

// Echo sends back only payloads of its own payload type: a
// telephone-event, comfort noise or PCMU would go out labelled as PCMA.
func TestEchoOnlyOwnPayloadType(t *testing.T) {
	b := newSession(t, nil)
	peer, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	b.Start(netip.MustParseAddrPort(peer.LocalAddr().String()), PCMA, 101, Echo)

	bAddr := netip.AddrPortFrom(loopback, uint16(b.Port()))
	for i, pt := range []uint8{101, 13, PCMU, PCMA} {
		packet := make([]byte, 12+4)
		packet[0] = 2 << 6
		packet[1] = pt
		binary.BigEndian.PutUint16(packet[2:], uint16(i))
		binary.BigEndian.PutUint32(packet[8:], 1234)
		if _, err := peer.WriteToUDPAddrPort(packet, bAddr); err != nil {
			t.Fatal(err)
		}
	}

	buf := make([]byte, 2048)
	if err := peer.SetReadDeadline(time.Now().Add(200 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var echoed []uint8
	for {
		n, err := peer.Read(buf)
		if err != nil {
			break
		}
		if n >= 12 {
			echoed = append(echoed, buf[1]&0x7F)
		}
	}
	if !slices.Equal(echoed, []uint8{PCMA}) || b.Stats().Received != 4 {
		t.Errorf("echoed payload types %v of %d received, want only the PCMA one", echoed, b.Stats().Received)
	}
}

func TestSilenceAndEcho(t *testing.T) {
	var mu sync.Mutex
	var tapped [][]byte
	a := newSession(t, func(_ time.Time, _, _ netip.AddrPort, b []byte) {
		mu.Lock()
		tapped = append(tapped, b)
		mu.Unlock()
	})
	b := newSession(t, nil)
	aAddr := netip.AddrPortFrom(loopback, uint16(a.Port()))
	bAddr := netip.AddrPortFrom(loopback, uint16(b.Port()))

	b.Start(aAddr, PCMA, 0, Echo)
	a.Start(bAddr, PCMA, 0, Silence)
	time.Sleep(300 * time.Millisecond)
	a.Stop()
	time.Sleep(50 * time.Millisecond)
	b.Stop()

	sa, sb := a.Stats(), b.Stats()
	if sa.Sent < 10 || sb.Received != sa.Sent {
		t.Errorf("a sent %d, b received %d", sa.Sent, sb.Received)
	}
	if sb.Sent != sb.Received || sa.Received != sb.Sent {
		t.Errorf("echo: b received %d and sent %d, a received %d", sb.Received, sb.Sent, sa.Received)
	}
	if sa.Lost != 0 || sb.Lost != 0 {
		t.Errorf("lost %d and %d on localhost", sa.Lost, sb.Lost)
	}
	if sb.Source != aAddr {
		t.Errorf("b's source %s, want %s", sb.Source, aAddr)
	}

	// Check a's packets: marker on the first only, PCMA silence, steps of 160.
	mu.Lock()
	defer mu.Unlock()
	var first []byte
	for _, p := range tapped {
		if binary.BigEndian.Uint32(p[8:]) == a.ssrc { // a's own packets, not the echo it received
			if first == nil {
				first = p
				if p[1] != 0x80|PCMA || p[12] != 0xD5 || len(p) != 172 {
					t.Errorf("first packet header %x payload %x len %d", p[:2], p[12], len(p))
				}
			} else if p[1] != PCMA {
				t.Errorf("only the first packet has the marker bit, got %x", p[1])
				break
			}
		}
	}
	if first == nil {
		t.Fatal("no packet from a was captured")
	}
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

func TestDTMFRefused(t *testing.T) {
	a := newSession(t, nil)
	if _, err := a.DTMF("1", 100*time.Millisecond, 0); err == nil {
		t.Error("DTMF on a session that does not send must fail")
	}
	a.Start(netip.AddrPortFrom(loopback, 9), PCMU, 0, Silence)
	if _, err := a.DTMF("1", 100*time.Millisecond, 0); err == nil {
		t.Error("DTMF without telephone-event must fail")
	}
	a.Start(netip.AddrPortFrom(loopback, 9), PCMU, 101, Silence)
	for _, digits := range []string{"", "12x"} {
		if _, err := a.DTMF(digits, 100*time.Millisecond, 0); err == nil {
			t.Errorf("DTMF(%q) must fail", digits)
		}
	}
	if _, err := a.DTMF("1", 10*time.Millisecond, 0); err == nil {
		t.Error("a 10 ms digit must be refused")
	}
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

func TestG711(t *testing.T) {
	if encodeULaw(0) != 0xFF || encodeALaw(0) != 0xD5 {
		t.Error("silence must be 0xFF (PCMU) and 0xD5 (PCMA)")
	}
	if encodeULaw(32767) != 0x80 || encodeALaw(32767) != 0xAA {
		t.Errorf("full scale: %x %x", encodeULaw(32767), encodeALaw(32767))
	}
	if tonePCMU[0] == tonePCMU[2] || len(tonePCMU) != 160 {
		t.Error("the tone must vary within a packet")
	}
}

func TestParsePacket(t *testing.T) {
	p := make([]byte, 12+8+4+3) // one CSRC, an extension of one word, 3 bytes of payload... with padding
	p[0] = 2<<6 | 0x20 | 0x10 | 1
	binary.BigEndian.PutUint16(p[2:], 7)
	binary.BigEndian.PutUint32(p[8:], 42)
	binary.BigEndian.PutUint16(p[16+2:], 1) // extension length: 1 word
	copy(p[24:], []byte{9, 9, 1})           // payload 9 9, then 1 byte of padding
	seq, ssrc, body, ok := parsePacket(p)
	if !ok || seq != 7 || ssrc != 42 || string(body) != "\x09\x09" {
		t.Errorf("got seq %d ssrc %d body %x ok %v", seq, ssrc, body, ok)
	}
	if _, _, _, ok := parsePacket([]byte("not rtp at all")); ok {
		t.Error("text must not parse as RTP")
	}
}
