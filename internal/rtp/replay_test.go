package rtp

import (
	"bytes"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// peer returns a UDP destination and a read of its next datagram, nil
// when none comes within wait.
func peer(t *testing.T) (netip.AddrPort, func(wait time.Duration) []byte) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn.LocalAddr().(*net.UDPAddr).AddrPort(), func(wait time.Duration) []byte {
		buf := make([]byte, 0xFFFF)
		if err := conn.SetReadDeadline(time.Now().Add(wait)); err != nil {
			t.Fatal(err)
		}
		n, err := conn.Read(buf)
		if err != nil {
			return nil
		}
		return buf[:n]
	}
}

// TestReplay checks the datagrams of a replayed file: each one as it is,
// RTP or not, at its time, and nothing in between or after. Those due
// while stopped are skipped, replaying the same file resumes it at the
// current time, another file starts from its beginning, and DTMF is
// refused.
func TestReplay(t *testing.T) {
	a := newSession(t)
	dst, read := peer(t)
	file := []Recorded{
		{0, rtpPacket(PCMU, 1, 0, 7)},
		{40 * time.Millisecond, []byte("not RTP")},
		{250 * time.Millisecond, rtpPacket(101, 2, 160, 7)},
	}
	a.Replay(dst, PCMU, 101, "a.pcap", file)
	if _, err := a.DTMF("1", 100*time.Millisecond, 100*time.Millisecond); err == nil || !strings.Contains(err.Error(), "a WAV file") {
		t.Errorf("DTMF during a replay: got %v", err)
	}
	var first time.Time
	for i, want := range file {
		got := read(time.Second)
		if i == 0 {
			first = time.Now()
		}
		if off := time.Since(first) - want.At; !bytes.Equal(got, want.Datagram) || off < -10*time.Millisecond || off > 10*time.Millisecond {
			t.Errorf("datagram %d: %q, %v off its time, want %q", i+1, got, off, want.Datagram)
		}
	}
	if got := read(300 * time.Millisecond); got != nil {
		t.Errorf("sent %q after the last datagram", got)
	}
	if st := a.Stats(); st.Sent != 3 {
		t.Errorf("sent %d, want the 3 datagrams", st.Sent)
	}

	file = []Recorded{{0, []byte("1")}, {100 * time.Millisecond, []byte("2")}, {200 * time.Millisecond, []byte("3")}}
	a.Replay(dst, PCMU, 0, "b.pcap", file)
	read(time.Second)
	a.Stop()
	time.Sleep(150 * time.Millisecond)
	a.Replay(dst, PCMU, 0, "b.pcap", file)
	if got := read(time.Second); string(got) != "3" {
		t.Errorf("resumed with %q, want the datagram due after 150 ms stopped", got)
	}
	a.Replay(dst, PCMU, 0, "c.pcap", []Recorded{{0, []byte("c")}})
	if got := read(time.Second); string(got) != "c" {
		t.Errorf("another file starts with %q, want its first datagram", got)
	}
}
