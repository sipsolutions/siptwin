package rtp

import (
	"encoding/binary"
	"maps"
	"math"
	"net/netip"
	"slices"
	"time"
)

// RTCP packet types (RFC 3550 section 12.1).
const (
	typeSR   = 200
	typeRR   = 201
	typeSDES = 202
	typeBYE  = 203
)

// clockRate is the RTP clock of G.711 and telephone-event, in Hz.
const clockRate = 8000

// maxBlocks is the most report blocks an SR or RR holds: its count has 5 bits.
const maxBlocks = 31

// ntpEpoch is 1970 in seconds since 1900, the NTP epoch.
const ntpEpoch = 2208988800

// RTCPStats are the RTCP a session sent and received.
type RTCPStats struct {
	Received uint64      // valid compound packets
	Sent     uint64      // reports, and datagrams an echo or a replay sent as RTCP
	Sender   *SenderInfo // from the latest SR; nil before one arrives
	Report   *Report     // the latest report block about a stream the session sends; nil before one arrives
	CNAME    string      // the latest SDES CNAME
	Bye      bool        // a BYE arrived
}

// SenderInfo holds the counts of a sender report (RFC 3550 section 6.4.1).
type SenderInfo struct {
	Packets, Octets uint32
}

// Report is a reception report block (RFC 3550 section 6.4.1).
type Report struct {
	FractionLost uint8  // packets lost since the previous report, in 256ths
	Lost         int32  // packets lost in all
	HighestSeq   uint32 // extended highest sequence number received
	Jitter       uint32 // interarrival jitter, in timestamp units
	// RTT is the round-trip time, known when the block answers a sender
	// report of the session (LSR and DLSR).
	RTT    time.Duration
	HasRTT bool
}

// RTCP sets where the session's RTCP goes and whether it shares the RTP
// port (rtcp-mux, RFC 5761). The session reports every interval, starting
// one interval later, until it closes; interval 0 sends no reports. An
// echo sends none of its own. Like Start, RTCP may be called again.
func (s *Session) RTCP(dst netip.AddrPort, mux bool, interval time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if interval != s.interval {
		s.nextReport = time.Now().Add(interval)
	}
	s.rtcpDst, s.mux, s.interval = dst, mux, interval
}

// reportDueLocked sends the session's report when it is due.
func (s *Session) reportDueLocked(now time.Time) {
	if s.interval > 0 && s.mode != Echo && !now.Before(s.nextReport) {
		s.sendRTCPLocked(s.reportLocked(now, false))
		s.nextReport = now.Add(s.interval)
	}
}

// sendRTCPLocked sends a compound packet from the RTCP port, or from the
// RTP port with rtcp-mux.
func (s *Session) sendRTCPLocked(packet []byte) {
	conn, local := s.rtcpConn, s.rtcpLocal
	if s.mux {
		conn, local = s.conn, s.local
	}
	if _, err := conn.WriteToUDPAddrPort(packet, s.rtcpDst); err != nil {
		return
	}
	s.rtcp.Sent++
	if s.tap != nil {
		s.tap(time.Now(), local, s.rtcpDst, packet)
	}
}

// receiveRTCPLocked records a compound packet; an invalid one counts nowhere.
func (s *Session) receiveRTCPLocked(datagram []byte, now time.Time) {
	c, ok := parseRTCP(datagram)
	if !ok {
		return
	}
	s.rtcp.Received++
	if c.sender != nil {
		s.rtcp.Sender = c.sender
		s.srs[c.srSSRC] = lastSR{ntp: c.ntp, at: now}
	}
	for _, b := range c.blocks {
		if b.ssrc == s.own.ssrc || (s.replayed != nil && b.ssrc == s.replayed.ssrc) {
			s.rtcp.Report = b.report(now)
		}
	}
	if c.cname != "" {
		s.rtcp.CNAME = c.cname
	}
	s.rtcp.Bye = s.rtcp.Bye || c.bye
}

// IsRTCP tells RTCP from RTP on a shared port by its second octet (RFC 5761
// section 4).
func IsRTCP(datagram []byte) bool {
	return len(datagram) >= 2 && datagram[1] >= 192 && datagram[1] <= 223
}

// reportLocked builds the session's compound packet (RFC 3550 section 6.1)
// for the stream it sent last, its own or a replayed one: an SR if that
// stream sent RTP since the last report, else an RR, with a block per
// source received since then, then the CNAME, then a BYE when bye is set.
func (s *Session) reportLocked(now time.Time, bye bool) []byte {
	blocks := s.blocksLocked(now)
	src := &s.own
	if s.replayLast {
		src = s.replayed
	}
	sr := src.packets != src.atReport
	src.atReport = src.packets
	var b []byte
	start := len(b)
	if sr {
		b = appendHeader(b, len(blocks), typeSR)
		b = binary.BigEndian.AppendUint32(b, src.ssrc)
		b = binary.BigEndian.AppendUint64(b, ntpTime(now))
		b = binary.BigEndian.AppendUint32(b, src.rtpTime(now))
		b = binary.BigEndian.AppendUint32(b, src.packets)
		b = binary.BigEndian.AppendUint32(b, src.octets)
	} else {
		b = appendHeader(b, len(blocks), typeRR)
		b = binary.BigEndian.AppendUint32(b, src.ssrc)
	}
	for _, block := range blocks {
		b = block.append(b)
	}
	b = finish(b, start)

	start = len(b)
	b = appendHeader(b, 1, typeSDES)
	b = binary.BigEndian.AppendUint32(b, src.ssrc)
	b = append(b, 1, byte(len(s.cname))) // #nosec G115 -- New keeps the CNAME within 255 octets
	b = append(b, s.cname...)
	b = append(b, 0) // the end of the items
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	b = finish(b, start)

	if bye {
		start = len(b)
		b = appendHeader(b, 1, typeBYE)
		b = binary.BigEndian.AppendUint32(b, src.ssrc)
		b = finish(b, start)
	}
	return b
}

// sentStream is a stream the session sends, as its sender reports
// describe it (RFC 3550 section 6.4.1): its own, or a replayed one.
type sentStream struct {
	ssrc            uint32
	packets, octets uint32    // the RTP packets sent and their payload octets
	atReport        uint32    // packets at the last report: SR or RR
	clockTS         uint32    // the timestamp of the latest audio sent
	clockAt         time.Time // when it went out
}

// count records a packet of the stream with its payload octets.
func (st *sentStream) count(payload int) {
	st.packets++
	st.octets += uint32(payload) // #nosec G115 -- one datagram
}

// rtpTime returns now on the stream's RTP clock, as an SR gives it: the
// timestamp of the latest audio sent, plus the time since.
func (st *sentStream) rtpTime(now time.Time) uint32 {
	return st.clockTS + uint32(now.Sub(st.clockAt)*clockRate/time.Second) // #nosec G115 -- the clock wraps like RTP timestamps
}

// replayedLocked makes the reports describe the source of a replayed RTP
// packet: its SSRC, what the replay sent of it, and its clock. A
// telephone-event keeps the timestamp of its start, so the clock follows
// the audio packets. A new SSRC starts a new stream.
func (s *Session) replayedLocked(datagram []byte, at time.Time) {
	p, ok := parsePacket(datagram)
	if !ok || IsRTCP(datagram) {
		return
	}
	st := s.replayed
	if st == nil || st.ssrc != p.ssrc {
		st = &sentStream{ssrc: p.ssrc}
		s.replayed = st
	}
	st.count(len(p.payload))
	if s.eventPT == 0 || p.pt != s.eventPT || st.clockAt.IsZero() {
		st.clockTS, st.clockAt = p.timestamp, at
	}
	s.replayLast = true
}

// blocksLocked returns a report block per source received since the last
// report (RFC 3550 section 6.4.1), in SSRC order, and starts the next
// reporting interval of each.
func (s *Session) blocksLocked(now time.Time) []reportBlock {
	var blocks []reportBlock
	for _, ssrc := range slices.Sorted(maps.Keys(s.streams)) {
		if len(blocks) == maxBlocks {
			break
		}
		st := s.streams[ssrc]
		if st.received == st.counted {
			continue
		}
		b := st.block(ssrc)
		if sr, ok := s.srs[ssrc]; ok {
			b.lsr, b.dlsr = sr.ntp, dlsrUnits(now.Sub(sr.at))
		}
		blocks = append(blocks, b)
	}
	return blocks
}

// appendHeader starts an RTCP packet: version 2, the count and the type.
// finish fills in its length.
func appendHeader(b []byte, count int, pt byte) []byte {
	return append(b, 2<<6|byte(count), pt, 0, 0) // #nosec G115 -- a count is at most maxBlocks
}

// finish sets the length of the packet that starts at start, in 32-bit
// words minus one.
func finish(b []byte, start int) []byte {
	binary.BigEndian.PutUint16(b[start+2:], uint16((len(b)-start)/4-1)) // #nosec G115 -- a report is far below 256 KiB
	return b
}

// reportBlock is a reception report block as it is on the wire.
type reportBlock struct {
	ssrc      uint32
	fraction  uint8
	lost      int32 // 24 bits
	highest   uint32
	jitter    uint32
	lsr, dlsr uint32
}

func (r reportBlock) append(b []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, r.ssrc)
	var lost [4]byte
	binary.BigEndian.PutUint32(lost[:], uint32(r.lost)) // #nosec G115 -- two's complement, of which 24 bits go out
	b = append(b, r.fraction)
	b = append(b, lost[1:]...)
	b = binary.BigEndian.AppendUint32(b, r.highest)
	b = binary.BigEndian.AppendUint32(b, r.jitter)
	b = binary.BigEndian.AppendUint32(b, r.lsr)
	return binary.BigEndian.AppendUint32(b, r.dlsr)
}

func parseBlock(b []byte) reportBlock {
	lost := uint32(b[5])<<16 | uint32(b[6])<<8 | uint32(b[7])
	if lost&0x800000 != 0 {
		lost |= 0xFF000000
	}
	return reportBlock{
		ssrc:     binary.BigEndian.Uint32(b),
		fraction: b[4],
		lost:     int32(lost), // #nosec G115 -- 24 bits, sign-extended
		highest:  binary.BigEndian.Uint32(b[8:]),
		jitter:   binary.BigEndian.Uint32(b[12:]),
		lsr:      binary.BigEndian.Uint32(b[16:]),
		dlsr:     binary.BigEndian.Uint32(b[20:]),
	}
}

// report returns the block as received at now. Its round-trip time is
// the arrival minus LSR and DLSR (RFC 3550 section 6.4.1).
func (r reportBlock) report(now time.Time) *Report {
	rep := &Report{FractionLost: r.fraction, Lost: r.lost, HighestSeq: r.highest, Jitter: r.jitter}
	if r.lsr != 0 {
		units := int32(ntpMiddle(now) - r.lsr - r.dlsr) // #nosec G115 -- a difference of wrapping clocks
		rep.RTT, rep.HasRTT = time.Duration(max(0, units))*time.Second/65536, true
	}
	return rep
}

// lastSR is a source's latest sender report: the middle 32 bits of its NTP
// timestamp, and when it arrived.
type lastSR struct {
	ntp uint32
	at  time.Time
}

// compound is what a session reads in a compound RTCP packet.
type compound struct {
	sender *SenderInfo
	srSSRC uint32 // the source of the SR
	ntp    uint32 // the middle 32 bits of the SR's NTP timestamp
	blocks []reportBlock
	cname  string
	bye    bool
}

// parseRTCP reads a compound packet, checked as in RFC 3550 appendix A.2:
// version 2, an SR or RR first, padding only in the last packet, and
// lengths that add up to the datagram. APP and unknown packets are skipped.
func parseRTCP(b []byte) (c compound, ok bool) {
	if len(b) == 0 {
		return c, false
	}
	for off := 0; off < len(b); {
		if len(b)-off < 4 || b[off]>>6 != 2 {
			return c, false
		}
		count, pt, padded := int(b[off]&0x1F), b[off+1], b[off]&0x20 != 0
		end := off + 4*(int(binary.BigEndian.Uint16(b[off+2:]))+1)
		if end > len(b) || (padded && end != len(b)) || (off == 0 && pt != typeSR && pt != typeRR) {
			return c, false
		}
		body := b[off+4 : end]
		if padded {
			if len(body) == 0 {
				return c, false
			}
			pad := int(body[len(body)-1])
			if pad == 0 || pad > len(body) {
				return c, false
			}
			body = body[:len(body)-pad]
		}
		switch pt {
		case typeSR, typeRR:
			if !c.readReport(pt, count, body) {
				return c, false
			}
		case typeSDES:
			if !c.readSDES(count, body) {
				return c, false
			}
		case typeBYE:
			c.bye = true
		}
		off = end
	}
	return c, true
}

func (c *compound) readReport(pt byte, count int, body []byte) bool {
	size := 4 + 24*count
	if pt == typeSR {
		size += 20
	}
	if len(body) < size {
		return false
	}
	blocks := body[4:]
	if pt == typeSR {
		c.sender = &SenderInfo{Packets: binary.BigEndian.Uint32(body[16:]), Octets: binary.BigEndian.Uint32(body[20:])}
		c.srSSRC, c.ntp = binary.BigEndian.Uint32(body), binary.BigEndian.Uint32(body[6:])
		blocks = body[24:]
	}
	for i := range count {
		c.blocks = append(c.blocks, parseBlock(blocks[24*i:]))
	}
	return true
}

// readSDES reads the CNAME of SDES chunks: an SSRC, items of a type, a
// length and text, then a null octet and padding to 32 bits.
func (c *compound) readSDES(count int, body []byte) bool {
	for range count {
		i := 4
		for {
			if i >= len(body) {
				return false
			}
			if body[i] == 0 {
				break
			}
			if i+2 > len(body) || i+2+int(body[i+1]) > len(body) {
				return false
			}
			if text := body[i+2 : i+2+int(body[i+1])]; body[i] == 1 {
				c.cname = string(text)
			}
			i += 2 + int(body[i+1])
		}
		i = (i/4 + 1) * 4
		if i > len(body) {
			return false
		}
		body = body[i:]
	}
	return true
}

// ntpTime returns t as a 64-bit NTP timestamp (RFC 3550 section 4).
func ntpTime(t time.Time) uint64 {
	seconds := uint64(t.Unix()) + ntpEpoch         // #nosec G115 -- the clock is past 1970
	fraction := uint64(t.Nanosecond()) << 32 / 1e9 // #nosec G115 -- below one second
	return seconds<<32 | fraction
}

// ntpMiddle returns the middle 32 bits of t's NTP timestamp, the unit of
// LSR.
func ntpMiddle(t time.Time) uint32 {
	return uint32(ntpTime(t) >> 16) // #nosec G115 -- the conversion drops the top 16 bits on purpose
}

// dlsrUnits returns d in units of 1/65536 s, the unit of DLSR.
func dlsrUnits(d time.Duration) uint32 {
	return uint32(min(max(0, d.Seconds()*65536), math.MaxUint32))
}
