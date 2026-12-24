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

// receiverReport returns a compound packet with an RR, no report block and
// a CNAME, as a session that sends no RTP builds it.
func receiverReport(ssrc uint32) []byte {
	s := &Session{own: sentStream{ssrc: ssrc}, cname: "peer@192.0.2.1", streams: map[uint32]*stream{}, srs: map[uint32]lastSR{}}
	return s.reportLocked(time.Now(), false)
}

// TestPortPair checks that a session binds the port after its even RTP
// port for RTCP, and that an explicit port whose next one is taken fails.
func TestPortPair(t *testing.T) {
	a := newSession(t)
	if a.Port()%2 != 0 {
		t.Errorf("RTP port %d is odd", a.Port())
	}
	if conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: a.Port() + 1}); err == nil {
		conn.Close()
		t.Errorf("port %d is free: the session does not hold it for RTCP", a.Port()+1)
	}
	taken, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	port := taken.LocalAddr().(*net.UDPAddr).Port
	if s, err := New(Options{Bind: loopback, LocalIP: loopback, Port: port - 1}); err == nil {
		s.Close()
		t.Errorf("port %d: no error with port %d taken", port-1, port)
	} else if !strings.Contains(err.Error(), "cannot bind RTCP port") {
		t.Errorf("port %d: %v", port-1, err)
	}
}

// TestRTCPWire checks a report block and an SDES CNAME against bytes laid
// out by hand as in RFC 3550 section 6, in both directions.
func TestRTCPWire(t *testing.T) {
	block := []byte{
		0x0A, 0x0B, 0x0C, 0x0D, // SSRC of the source reported
		0x40, 0xFF, 0xFF, 0xFE, // fraction lost 64/256, cumulative lost -2
		0x00, 0x01, 0x00, 0x05, // extended highest sequence number
		0x00, 0x00, 0x00, 0x10, // jitter
		0x11, 0x11, 0x22, 0x22, // LSR
		0x00, 0x00, 0x80, 0x00, // DLSR: half a second
	}
	want := reportBlock{ssrc: 0x0A0B0C0D, fraction: 64, lost: -2, highest: 0x10005, jitter: 16, lsr: 0x11112222, dlsr: 0x8000}
	if got := want.append(nil); !bytes.Equal(got, block) {
		t.Errorf("block written\n% x, want\n% x", got, block)
	}
	packet := append([]byte{0x81, typeRR, 0x00, 0x07, 0x01, 0x02, 0x03, 0x04}, block...)
	packet = append(packet,
		0x81, typeSDES, 0x00, 0x03, 0x01, 0x02, 0x03, 0x04, // one chunk
		0x01, 0x03, 'x', '@', 'y', 0x00, 0x00, 0x00, // CNAME, the end of the items, padding
	)
	c, ok := parseRTCP(packet)
	if !ok || len(c.blocks) != 1 || c.blocks[0] != want || c.cname != "x@y" || c.sender != nil || c.bye {
		t.Errorf("parsed %+v, %v", c, ok)
	}
}

// TestRTCPCodec builds the session's reports and reads them back: an SR
// with its counts, its RTP time, a block with loss and LSR, a CNAME and a
// BYE, then RRs once no RTP went out, without the block while its source
// is silent. It also checks the compound packets that RFC 3550 appendix
// A.2 rejects.
func TestRTCPCodec(t *testing.T) {
	now := time.Now()
	in := &stream{}
	for _, seq := range []uint16{10, 11, 13} {
		in.update(seq)
	}
	s := &Session{
		own:     sentStream{ssrc: 0x11223344, packets: 5, octets: 800, clockTS: 1234, clockAt: now.Add(-packetInterval)},
		cname:   "alice@127.0.0.1",
		streams: map[uint32]*stream{0xAABBCCDD: in},
		srs:     map[uint32]lastSR{0xAABBCCDD: {ntp: 0x12345678, at: now.Add(-500 * time.Millisecond)}},
	}
	b := s.reportLocked(now, true)
	c, ok := parseRTCP(b)
	if !ok || c.sender == nil || *c.sender != (SenderInfo{5, 800}) || c.srSSRC != s.own.ssrc || c.ntp != ntpMiddle(now) {
		t.Fatalf("SR: %+v, %v", c, ok)
	}
	if got := binary.BigEndian.Uint32(b[16:]); got != 1234+samplesPerPacket {
		t.Errorf("RTP timestamp %d, want %d: 20 ms after the latest packet", got, 1234+samplesPerPacket)
	}
	wantBlock := reportBlock{ssrc: 0xAABBCCDD, fraction: 1 * 256 / 4, lost: 1, highest: 13, lsr: 0x12345678, dlsr: 0x8000}
	if len(c.blocks) != 1 || c.blocks[0] != wantBlock {
		t.Errorf("blocks %+v, want %+v", c.blocks, wantBlock)
	}
	if c.cname != "alice@127.0.0.1" || !c.bye {
		t.Errorf("cname %q, bye %v", c.cname, c.bye)
	}

	c, ok = parseRTCP(s.reportLocked(now, false))
	if !ok || c.sender != nil || len(c.blocks) != 0 || c.bye {
		t.Errorf("RR after a silent interval: %+v, %v, want no block", c, ok)
	}
	in.update(14)
	c, ok = parseRTCP(s.reportLocked(now, false))
	wantBlock.fraction, wantBlock.highest = 0, 14 // nothing lost since the last block
	if !ok || len(c.blocks) != 1 || c.blocks[0] != wantBlock {
		t.Errorf("RR: %+v, %v, want the block %+v", c, ok, wantBlock)
	}

	first := 4 * (int(binary.BigEndian.Uint16(b[2:])) + 1)
	version1 := bytes.Clone(b)
	version1[0] = 1<<6 | version1[0]&0x3F
	padded := bytes.Clone(b)
	padded[0] |= 0x20
	for name, bad := range map[string][]byte{
		"empty":                       {},
		"version 1":                   version1,
		"SDES first":                  b[first:],
		"cut short":                   b[:len(b)-4],
		"padding before the last one": padded,
	} {
		if c, ok := parseRTCP(bad); ok {
			t.Errorf("%s: accepted as %+v", name, c)
		}
	}
}

// TestRTCPReports checks the reports a session sends to a plain UDP peer:
// SRs one interval apart with a CNAME and consistent clocks and counts,
// a block about the peer's stream with its loss, jitter, LSR and DLSR,
// RRs once the session stops sending RTP, and a BYE when it closes.
func TestRTCPReports(t *testing.T) {
	a := newSession(t)
	rtpDst, _ := receiver(t)
	rtcpDst, receive := receiver(t)
	started := time.Now()
	a.Start(rtpDst, PCMU, 0, Tone)
	a.RTCP(rtcpDst, false, 100*time.Millisecond)

	sr1 := receive()
	at1 := time.Now()
	sr2 := receive()
	at2 := time.Now()
	if d := at1.Sub(started); d < 80*time.Millisecond || d > 200*time.Millisecond {
		t.Errorf("first report after %v, want one interval", d)
	}
	if d := at2.Sub(at1); d < 60*time.Millisecond || d > 160*time.Millisecond {
		t.Errorf("reports %v apart, want 100 ms", d)
	}
	c1, ok1 := parseRTCP(sr1)
	c2, ok2 := parseRTCP(sr2)
	if !ok1 || !ok2 || c1.sender == nil || c2.sender == nil || c1.srSSRC != a.own.ssrc || c1.cname != "siptwin@127.0.0.1" {
		t.Fatalf("reports %+v and %+v", c1, c2)
	}
	if c2.sender.Packets <= c1.sender.Packets || c2.sender.Octets != samplesPerPacket*c2.sender.Packets {
		t.Errorf("sender counts %+v then %+v", *c1.sender, *c2.sender)
	}
	ntp := float64(binary.BigEndian.Uint64(sr2[8:])-binary.BigEndian.Uint64(sr1[8:])) / (1 << 32)
	rtpTicks := float64(binary.BigEndian.Uint32(sr2[16:]) - binary.BigEndian.Uint32(sr1[16:]))
	if d := rtpTicks - ntp*clockRate; d < -2*samplesPerPacket || d > 2*samplesPerPacket {
		t.Errorf("RTP clock moved %v, NTP clock %v s", rtpTicks, ntp)
	}

	// The peer sends an SR, then five packets of one instant, 20 ms
	// apart, with 3 missing.
	srSent := time.Now()
	peerSR := (&Session{own: sentStream{ssrc: 7, packets: 1}, cname: "peer", streams: map[uint32]*stream{}, srs: map[uint32]lastSR{}}).reportLocked(srSent, false)
	if _, err := dial(t, a.Port()+1).Write(peerSR); err != nil {
		t.Fatal(err)
	}
	peer := dial(t, a.Port())
	for _, seq := range []uint16{1, 2, 4, 5, 6} {
		if _, err := peer.Write(rtpPacket(PCMU, seq, 0, 7)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(packetInterval)
	}
	var block reportBlock
	for block.highest != 6 {
		c, _ := parseRTCP(receive())
		for _, b := range c.blocks {
			if b.ssrc == 7 {
				block = b
			}
		}
	}
	if block.lost != 1 || block.highest != 6 || block.lsr != ntpMiddle(srSent) {
		t.Errorf("block %+v, want 1 lost, 6 highest and the SR's LSR", block)
	}
	if block.jitter < 20 || block.jitter > 60 {
		t.Errorf("jitter %d, want about 36 for 160 ticks of transit growth per packet", block.jitter)
	}
	if delay, since := time.Duration(block.dlsr)*time.Second/65536, time.Since(srSent); delay < 3*packetInterval || delay > since {
		t.Errorf("DLSR %v, want from the last packet to the %v since the SR", delay, since)
	}

	a.Stop()
	var rr compound
	for range 3 {
		if rr, _ = parseRTCP(receive()); rr.sender == nil {
			break
		}
	}
	if rr.sender != nil || rr.cname == "" {
		t.Errorf("after Stop: %+v, want an RR with a CNAME", rr)
	}
	a.Close()
	if bye, _ := parseRTCP(receive()); !bye.bye {
		t.Errorf("at Close: %+v, want a BYE", bye)
	}
}

// TestRTCPReceive checks what a session reads in the RTCP of its peer: the
// SR counts, the block about its own stream with the round-trip time, the
// CNAME and the BYE. A datagram that is not a valid compound counts nowhere.
func TestRTCPReceive(t *testing.T) {
	a := newSession(t)
	rtpDst, _ := receiver(t)
	rtcpDst, receive := receiver(t)
	a.Start(rtpDst, PCMU, 0, Silence)
	a.RTCP(rtcpDst, false, 50*time.Millisecond)
	sr, ok := parseRTCP(receive())
	if !ok || sr.sender == nil {
		t.Fatalf("first report %+v", sr)
	}

	b := appendHeader(nil, 1, typeSR)
	b = binary.BigEndian.AppendUint32(b, 9)
	b = binary.BigEndian.AppendUint64(b, ntpTime(time.Now()))
	b = binary.BigEndian.AppendUint32(b, 0)
	b = binary.BigEndian.AppendUint32(b, 3)
	b = binary.BigEndian.AppendUint32(b, 480)
	b = reportBlock{ssrc: a.own.ssrc, fraction: 64, lost: 2, highest: 100, jitter: 80, lsr: sr.ntp}.append(b)
	b = finish(b, 0)
	start := len(b)
	b = appendHeader(b, 1, typeSDES)
	b = binary.BigEndian.AppendUint32(b, 9)
	b = append(b, 1, 13)
	b = append(b, "sut@192.0.2.1"...)
	b = append(b, 0) // the end of the items, on a 32-bit boundary
	b = finish(b, start)
	start = len(b)
	b = appendHeader(b, 1, typeBYE)
	b = binary.BigEndian.AppendUint32(b, 9)
	b = finish(b, start)

	peer := dial(t, a.Port()+1)
	for _, datagram := range [][]byte{b[start:], b} {
		if _, err := peer.Write(datagram); err != nil {
			t.Fatal(err)
		}
	}
	var st RTCPStats
	for deadline := time.Now().Add(time.Second); st.Received == 0 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
		st = a.Stats().RTCP
	}
	time.Sleep(20 * time.Millisecond)
	st = a.Stats().RTCP
	if st.Received != 1 || st.Sender == nil || *st.Sender != (SenderInfo{3, 480}) || st.CNAME != "sut@192.0.2.1" || !st.Bye {
		t.Fatalf("stats %+v", st)
	}
	r := st.Report
	if r == nil || r.FractionLost != 64 || r.Lost != 2 || r.HighestSeq != 100 || r.Jitter != 80 {
		t.Fatalf("report %+v", r)
	}
	if !r.HasRTT || r.RTT < 0 || r.RTT > 200*time.Millisecond {
		t.Errorf("RTT %v, known %v", r.RTT, r.HasRTT)
	}
}

// TestRTCPMux checks rtcp-mux: the session reports from its RTP port to
// the RTP destination, and counts RTCP on its RTP port as RTCP. Without
// mux, RTCP on the RTP port counts as RTP.
func TestRTCPMux(t *testing.T) {
	a := newSession(t)
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	dst := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	a.Start(dst, PCMU, 0, Silence)
	a.RTCP(dst, true, 60*time.Millisecond)
	buf := make([]byte, 1500)
	for {
		n, src, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			t.Fatal("no RTCP on the RTP destination:", err)
		}
		if IsRTCP(buf[:n]) {
			if int(src.Port()) != a.Port() {
				t.Errorf("RTCP from port %d, want the RTP port %d", src.Port(), a.Port())
			}
			break
		}
	}

	b := newSession(t)
	b.Start(dst, PCMU, 0, Silence)
	b.RTCP(netip.AddrPortFrom(dst.Addr(), dst.Port()+1), false, 0)
	for _, s := range []*Session{a, b} {
		if _, err := dial(t, s.Port()).Write(receiverReport(5)); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if st := a.Stats(); st.RTCP.Received != 1 || st.Received != 0 || st.PayloadTypes[typeRR&0x7F] != 0 {
		t.Errorf("with mux: %d RTCP, %d RTP received", st.RTCP.Received, st.Received)
	}
	if st := b.Stats(); st.RTCP.Received != 0 || st.Received != 1 || st.PayloadTypes[typeRR&0x7F] != 1 {
		t.Errorf("without mux: %d RTCP, %d RTP received", st.RTCP.Received, st.Received)
	}
}

// TestEchoRTCP checks that an echo sends back each datagram that reaches
// the RTCP port to the RTCP destination, and no report of its own.
func TestEchoRTCP(t *testing.T) {
	a := newSession(t)
	rtpDst, _ := receiver(t)
	rtcpDst, receive := receiver(t)
	a.Start(rtpDst, PCMU, 0, Echo)
	a.RTCP(rtcpDst, false, 50*time.Millisecond)
	peer := dial(t, a.Port()+1)
	for _, datagram := range [][]byte{bytes.Repeat([]byte("x"), 20), receiverReport(5)} {
		if _, err := peer.Write(datagram); err != nil {
			t.Fatal(err)
		}
		if got := receive(); !bytes.Equal(got, datagram) {
			t.Fatalf("echo % x, want % x", got, datagram)
		}
	}
	time.Sleep(120 * time.Millisecond)
	if st := a.Stats().RTCP; st.Sent != 2 || st.Received != 1 {
		t.Errorf("sent %d, received %d, want 2 echoed and 1 valid", st.Sent, st.Received)
	}
}
