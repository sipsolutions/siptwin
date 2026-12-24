package rtp

import (
	"bytes"
	"encoding/binary"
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

// TestReplayReports checks the reports of a replayed file: SRs about the
// source of its RTP, with what the replay sent of it, other datagrams
// left out, and a clock that follows the audio through a digit, whose
// events keep its start timestamp. The block the peer sends about that
// source gives the round-trip time, and the session's own RTP brings
// back its own SSRC.
func TestReplayReports(t *testing.T) {
	a := newSession(t)
	dst, _ := peer(t)
	rtcpDst, receive := receiver(t)
	const ssrc, eventPT = 9, 101
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	var file []Recorded
	for i := range 10 {
		file = append(file, Recorded{ms(20 * i), rtpPacket(PCMU, uint16(i), uint32(samplesPerPacket*i), ssrc)})
	}
	for i := range 20 {
		file = append(file, Recorded{ms(200 + 20*i), rtpPacket(eventPT, uint16(10+i), 10*samplesPerPacket, ssrc)})
	}
	file = append(file,
		Recorded{ms(600), []byte("not RTP")},
		Recorded{ms(600), receiverReport(5)},
		Recorded{ms(620), rtpPacket(PCMU, 30, 31*samplesPerPacket, ssrc)},
	)
	a.Replay(dst, PCMU, eventPT, "a.pcap", file)
	a.RTCP(rtcpDst, false, 100*time.Millisecond)

	// offset is the RTP timestamp of an SR minus its NTP time in RTP ticks.
	offset := func(b []byte) int32 {
		ntp := binary.BigEndian.Uint64(b[8:])
		ticks := uint32(ntp>>32*clockRate + (ntp&0xFFFFFFFF)*clockRate>>32)
		return int32(binary.BigEndian.Uint32(b[16:]) - ticks)
	}
	var last compound
	var first int32
	for n := 0; ; n++ {
		b := receive()
		c, ok := parseRTCP(b)
		if !ok {
			t.Fatalf("report %d is invalid: % x", n+1, b)
		}
		if c.sender == nil {
			break // an RR: the replay has ended
		}
		if c.srSSRC != ssrc {
			t.Fatalf("SR %d from SSRC %d, want the replayed %d", n+1, c.srSSRC, ssrc)
		}
		if n == 0 {
			first = offset(b)
		} else if d := offset(b) - first; d < -2*samplesPerPacket || d > 2*samplesPerPacket {
			t.Errorf("SR %d: RTP clock %d ticks off its NTP clock", n+1, d)
		}
		last = c
	}
	if want := (SenderInfo{31, 31 * samplesPerPacket}); last.sender == nil || *last.sender != want {
		t.Errorf("last SR counts %+v, want the %+v of the replayed RTP", last.sender, want)
	}

	rr := appendHeader(nil, 1, typeRR)
	rr = binary.BigEndian.AppendUint32(rr, 5)
	rr = reportBlock{ssrc: ssrc, highest: 30, lsr: last.ntp}.append(rr)
	if _, err := dial(t, a.Port()+1).Write(finish(rr, 0)); err != nil {
		t.Fatal(err)
	}
	var r *Report
	for deadline := time.Now().Add(time.Second); r == nil && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
		r = a.Stats().RTCP.Report
	}
	if r == nil || r.HighestSeq != 30 || !r.HasRTT || r.RTT > time.Second {
		t.Errorf("report %+v, want the block about the replayed source with its round-trip time", r)
	}

	a.Start(dst, PCMU, 0, Silence)
	for {
		if c, _ := parseRTCP(receive()); c.sender != nil {
			if c.srSSRC != a.own.ssrc {
				t.Errorf("SR from SSRC %d after Start, want the session's own %d", c.srSSRC, a.own.ssrc)
			}
			break
		}
	}
}
