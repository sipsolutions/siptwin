// Package rtp is siptwin's "level 1" media: a pair of UDP sockets, for RTP
// and RTCP (RFC 3550 section 11). It sends a 20 ms G.711 packet every 20 ms
// (silence, a 1 kHz tone or a WAV file, wav.go), sends captured
// datagrams as they are with their timing (replay.go) or sends back each
// datagram it receives, sends DTMF as RFC 4733 telephone-events
// (dtmf.go), counts the packets it receives per payload type, decodes the
// DTMF digits among them, and sends and reads RTCP reports (rtcp.go), on
// the RTP port with rtcp-mux.
//
// Three goroutines run for the session's lifetime: a reader per socket,
// which also sends back the datagrams of an echo, and a ticker that sends
// audio, DTMF and reports while they are due. A mutex guards the
// sending state and the statistics.
package rtp

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Mode says what a session sends.
type Mode string

const (
	Silence Mode = "silence"
	Tone    Mode = "tone"   // 1 kHz
	Echo    Mode = "echo"   // each received datagram, RTP or not, unchanged, as it arrives
	WAV     Mode = "wav"    // the samples given to Play, on their own clock, then silence
	Replay  Mode = "replay" // the datagrams given to Replay, as they are, at their times
)

// Payload types siptwin can send.
const (
	PCMU uint8 = 0
	PCMA uint8 = 8
)

const packetInterval = 20 * time.Millisecond

// Options configures a Session.
type Options struct {
	Bind    netip.Addr // IP to bind; invalid or unspecified for all interfaces
	Port    int        // 0 picks a free even port
	LocalIP netip.Addr // source address recorded by Tap
	CNAME   string     // the SDES CNAME of reports, at most 255 octets; "siptwin@" and LocalIP by default
	Tap     func(at time.Time, src, dst netip.AddrPort, datagram []byte)
}

// Session is one RTP endpoint.
type Session struct {
	conn      *net.UDPConn
	local     netip.AddrPort
	rtcpConn  *net.UDPConn
	rtcpLocal netip.AddrPort
	cname     string
	epoch     time.Time // zero of the arrival clock for jitter
	tap       func(at time.Time, src, dst netip.AddrPort, datagram []byte)
	done      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup

	mu         sync.Mutex // guards the fields below
	dst        netip.AddrPort
	pt         uint8
	eventPT    uint8 // the payload type of telephone-event; 0 when there is none
	mode       Mode
	file       string  // the file of mode WAV or Replay
	samples    []int16 // the samples of a WAV file
	played     int     // the samples due so far, sent or not
	replays    int     // Replay calls that started a file, to end the older ones
	sending    bool
	seq        uint16
	timestamp  uint32
	marker     bool
	sent       uint64
	own        sentStream  // silence, tone, WAV and DTMF, in sender reports
	replayed   *sentStream // the source of the latest replayed RTP; nil before one
	replayLast bool        // the latest RTP sent was replayed: the reports describe it
	lastSrc    netip.AddrPort
	streams    map[uint32]*stream // receive statistics per SSRC
	types      map[uint8]uint64   // packets received per payload type
	audible    uint64             // PCMU and PCMA packets received that are not silence
	events     []receivedEvent    // received DTMF, in arrival order
	dtmf       *dtmfSend          // nil when no digits are queued

	rtcpDst    netip.AddrPort
	mux        bool          // RTCP shares the RTP port (RFC 5761)
	interval   time.Duration // between reports; 0 when the session sends none
	nextReport time.Time
	rtcp       RTCPStats
	srs        map[uint32]lastSR // the latest SR of each source
}

// New opens the session's socket and starts its reader.
func New(opts Options) (*Session, error) {
	bind := opts.Bind
	if !bind.IsValid() {
		bind = netip.IPv4Unspecified()
	}
	conn, rtcpConn, err := listen(bind, opts.Port)
	if err != nil {
		return nil, err
	}
	port := conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	cname := opts.CNAME
	if cname == "" {
		cname = "siptwin@" + opts.LocalIP.String()
	}
	// Unpredictable initial values, as RFC 3550 section 5.1 recommends.
	var r [10]byte
	rand.Read(r[:])
	s := &Session{
		conn:      conn,
		local:     netip.AddrPortFrom(opts.LocalIP, port),
		rtcpConn:  rtcpConn,
		rtcpLocal: netip.AddrPortFrom(opts.LocalIP, port+1),
		cname:     cname[:min(len(cname), 255)],
		epoch:     time.Now(),
		tap:       opts.Tap,
		done:      make(chan struct{}),
		own:       sentStream{ssrc: binary.BigEndian.Uint32(r[0:])},
		seq:       binary.BigEndian.Uint16(r[4:]),
		timestamp: binary.BigEndian.Uint32(r[6:]),
		streams:   make(map[uint32]*stream),
		types:     make(map[uint8]uint64),
		srs:       make(map[uint32]lastSR),
	}
	s.wg.Go(s.read)
	s.wg.Go(s.readRTCP)
	s.wg.Go(s.tick)
	return s, nil
}

// listen binds the given port for RTP and the next one for RTCP, or a free
// pair from an even port when port is 0 (RFC 3550 section 11).
func listen(ip netip.Addr, port int) (rtpConn, rtcpConn *net.UDPConn, err error) {
	if port < 0 || port > 0xFFFE {
		return nil, nil, fmt.Errorf("rtp: port %d is out of range, with RTCP on the next one", port)
	}
	bind := func(port int) (*net.UDPConn, error) {
		return net.ListenUDP("udp4", &net.UDPAddr{IP: ip.AsSlice(), Port: port})
	}
	if port != 0 {
		if rtpConn, err = bind(port); err != nil {
			return nil, nil, fmt.Errorf("rtp: cannot bind port %d: %w", port, err)
		}
		if rtcpConn, err = bind(port + 1); err != nil {
			_ = rtpConn.Close()
			return nil, nil, fmt.Errorf("rtp: cannot bind RTCP port %d: %w", port+1, err)
		}
		return rtpConn, rtcpConn, nil
	}
	for range 50 {
		if rtpConn, err = bind(0); err != nil {
			return nil, nil, fmt.Errorf("rtp: cannot bind: %w", err)
		}
		if p := rtpConn.LocalAddr().(*net.UDPAddr).Port; p%2 == 0 && p < 0xFFFF {
			if rtcpConn, err = bind(p + 1); err == nil {
				return rtpConn, rtcpConn, nil
			}
		}
		_ = rtpConn.Close()
	}
	return nil, nil, errors.New("rtp: no free pair of ports")
}

func (s *Session) Port() int { return int(s.local.Port()) }

// Start sends to dst with payload type pt (PCMU or PCMA). eventPT is the
// payload type of telephone-event, for DTMF, or 0 when the SDP has none.
// On a running session it only changes the destination, payload types
// and mode.
func (s *Session) Start(dst netip.AddrPort, pt, eventPT uint8, mode Mode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.startLocked(dst, pt, eventPT, mode)
}

// Play starts as Start does, sending the 8 kHz samples of file, then
// silence. The file runs on its own clock from its first start, so each
// 20 ms frame goes at its time: the frames due while the session is
// stopped or sends DTMF are skipped. Playing the file the session plays
// already resumes it at the current time.
func (s *Session) Play(dst netip.AddrPort, pt, eventPT uint8, file string, samples []int16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mode != WAV || s.file != file {
		s.file, s.samples, s.played = file, samples, 0
	}
	s.startLocked(dst, pt, eventPT, WAV)
}

// startLocked sends from the next tick on. The first packet after a stop
// starts a talkspurt, with the marker bit.
func (s *Session) startLocked(dst netip.AddrPort, pt, eventPT uint8, mode Mode) {
	if !s.sending {
		s.marker = true
	}
	s.dst, s.pt, s.eventPT, s.mode, s.sending = dst, pt, eventPT, mode, true
}

// Stop stops sending. Receiving and counting go on.
func (s *Session) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sending = false
}

// Close sends a last report with a BYE if the session reports, stops the
// goroutines and closes the sockets. It may be called more than once.
func (s *Session) Close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		if s.interval > 0 && s.mode != Echo {
			s.sendRTCPLocked(s.reportLocked(time.Now(), true))
		}
		s.mu.Unlock()
		close(s.done)
		_ = s.conn.Close() // unblocks the readers
		_ = s.rtcpConn.Close()
	})
	s.wg.Wait()
}

// Stats are what a session sent and received.
type Stats struct {
	Sent     uint64 // own RTP, and datagrams an echo or a replay sent but not as RTCP
	Received uint64
	Audible  uint64         // PCMU and PCMA packets that are not silence
	Lost     uint64         // packets missing, per SSRC as in RFC 3550 A.3
	Source   netip.AddrPort // where the last packet came from
	// PayloadTypes counts the packets received per payload type.
	PayloadTypes map[uint8]uint64
	// Digits are the DTMF digits received as telephone-events of the
	// payload type Start was given.
	Digits string
	RTCP   RTCPStats
}

func (s *Session) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Stats{Sent: s.sent, Audible: s.audible, Source: s.lastSrc, PayloadTypes: maps.Clone(s.types), Digits: s.digitsLocked(), RTCP: s.rtcp}
	for _, in := range s.streams {
		st.Received += in.received
		st.Lost += in.lost()
	}
	return st
}

// tick is the ticker goroutine: every 20 ms, it sends what is due.
func (s *Session) tick() {
	ticker := time.NewTicker(packetInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case now := <-ticker.C:
			s.mu.Lock()
			s.tickLocked(now)
			s.mu.Unlock()
		}
	}
}

// tickLocked sends what is due every 20 ms: the next DTMF step while
// digits are queued, else audio while the session sends it, and a report
// when one is due.
func (s *Session) tickLocked(now time.Time) {
	audio, timestamp := s.audioLocked(), s.timestamp
	if s.dtmf != nil {
		s.sendDTMFLocked(audio)
	} else if s.sending && s.mode != Echo && s.mode != Replay {
		s.sendAudioLocked(audio)
	}
	if s.timestamp != timestamp {
		s.own.clockTS, s.own.clockAt = timestamp, now
	}
	s.reportDueLocked(now)
}

// audioLocked returns the audio due at this tick: silence, tone, or the
// file's next frame while some are left.
func (s *Session) audioLocked() []byte {
	if s.mode != WAV || s.played >= len(s.samples) {
		return payload(s.mode, s.pt)
	}
	frame := s.samples[s.played:min(s.played+samplesPerPacket, len(s.samples))]
	s.played += samplesPerPacket
	return encode(frame, s.pt)
}

// sendAudioLocked sends 20 ms of audio. The timestamp then moves on by
// its samples.
func (s *Session) sendAudioLocked(body []byte) {
	s.sendLocked(s.pt, s.marker, s.timestamp, body)
	s.timestamp += uint32(len(body)) // #nosec G115 -- one datagram; G.711 has one byte per sample
	s.marker = false
}

// sendLocked sends one packet under our own header.
func (s *Session) sendLocked(pt uint8, marker bool, timestamp uint32, body []byte) {
	packet := make([]byte, 12+len(body))
	packet[0] = 2 << 6 // version 2
	packet[1] = pt
	if marker {
		packet[1] |= 0x80
	}
	binary.BigEndian.PutUint16(packet[2:], s.seq)
	binary.BigEndian.PutUint32(packet[4:], timestamp)
	binary.BigEndian.PutUint32(packet[8:], s.own.ssrc)
	copy(packet[12:], body)
	if _, err := s.conn.WriteToUDPAddrPort(packet, s.dst); err != nil {
		return
	}
	s.seq++
	s.sent++
	s.own.count(len(body))
	s.replayLast = false
	if s.tap != nil {
		s.tap(time.Now(), s.local, s.dst, packet)
	}
}

// forwardLocked sends a datagram from conn to dst as it is, RTP or not,
// for an echo or a replay. Like a received datagram, it counts as RTCP
// from the RTCP port, or from the RTP port with rtcp-mux and an RTCP
// packet type, and in sent otherwise. It reports whether the datagram
// went out.
func (s *Session) forwardLocked(conn *net.UDPConn, local, dst netip.AddrPort, datagram []byte) bool {
	if _, err := conn.WriteToUDPAddrPort(datagram, dst); err != nil {
		return false
	}
	if conn == s.rtcpConn || (s.mux && IsRTCP(datagram)) {
		s.rtcp.Sent++
	} else {
		s.sent++
	}
	if s.tap != nil {
		s.tap(time.Now(), local, dst, bytes.Clone(datagram))
	}
	return true
}

// read is the reader goroutine of the RTP port. An echo sends back every
// datagram, whole: the buffer holds the largest UDP payload. Only RTP
// counts in the RTP stats; with rtcp-mux, RTCP counts as RTCP.
func (s *Session) read() {
	buf := make([]byte, 0xFFFF)
	for {
		n, src, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return // the socket was closed
		}
		now := time.Now()
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		datagram := buf[:n]
		if s.tap != nil {
			s.tap(now, src, s.local, bytes.Clone(datagram))
		}
		s.mu.Lock()
		if s.sending && s.mode == Echo {
			s.forwardLocked(s.conn, s.local, s.dst, datagram)
		}
		if s.mux && IsRTCP(datagram) {
			s.receiveRTCPLocked(datagram, now)
		} else if p, ok := parsePacket(datagram); ok {
			s.lastSrc = src
			in := s.streams[p.ssrc]
			if in == nil {
				in = &stream{}
				s.streams[p.ssrc] = in
			}
			in.update(p.seq)
			in.arrive(p.timestamp, s.clock(now))
			s.types[p.pt]++
			if audible(p) {
				s.audible++
			}
			if s.eventPT != 0 && p.pt == s.eventPT {
				s.receiveEventLocked(p)
			}
		}
		s.mu.Unlock()
	}
}

// readRTCP is the reader goroutine of the RTCP port. An echo sends back
// every datagram, whole, to the RTCP destination.
func (s *Session) readRTCP() {
	buf := make([]byte, 0xFFFF)
	for {
		n, src, err := s.rtcpConn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return // the socket was closed
		}
		now := time.Now()
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		datagram := buf[:n]
		if s.tap != nil {
			s.tap(now, src, s.rtcpLocal, bytes.Clone(datagram))
		}
		s.mu.Lock()
		if s.sending && s.mode == Echo {
			s.forwardLocked(s.rtcpConn, s.rtcpLocal, s.rtcpDst, datagram)
		}
		s.receiveRTCPLocked(datagram, now)
		s.mu.Unlock()
	}
}

// clock returns t on an 8 kHz clock, as RTP timestamps count, for jitter.
func (s *Session) clock(t time.Time) uint32 {
	return uint32(t.Sub(s.epoch) * clockRate / time.Second) // #nosec G115 -- the clock wraps like RTP timestamps
}

// packet is a received RTP packet.
type packet struct {
	pt        uint8
	seq       uint16
	timestamp uint32
	ssrc      uint32
	payload   []byte
}

// parsePacket reads an RTP packet. ok is false when the datagram is not
// RTP version 2.
func parsePacket(b []byte) (p packet, ok bool) {
	if len(b) < 12 || b[0]>>6 != 2 {
		return p, false
	}
	start := 12 + 4*int(b[0]&0x0F) // CSRC list
	if b[0]&0x10 != 0 {            // header extension
		if len(b) < start+4 {
			return p, false
		}
		start += 4 + 4*int(binary.BigEndian.Uint16(b[start+2:]))
	}
	end := len(b)
	if b[0]&0x20 != 0 { // padding: the last byte counts the padding bytes
		end -= int(b[len(b)-1])
	}
	if start > end {
		return p, false
	}
	return packet{
		pt:        b[1] & 0x7F,
		seq:       binary.BigEndian.Uint16(b[2:]),
		timestamp: binary.BigEndian.Uint32(b[4:]),
		ssrc:      binary.BigEndian.Uint32(b[8:]),
		payload:   b[start:end],
	}, true
}

// stream holds the receive statistics of one SSRC (RFC 3550 A.1, A.3 and
// A.8, without the probation step).
type stream struct {
	started  bool
	base     uint16 // first sequence number
	max      uint16 // highest sequence number
	cycles   uint64 // sequence number wrap-arounds, times 65536
	received uint64

	timed    bool
	transit  uint32  // arrival minus timestamp of the last packet
	jitter   float64 // in timestamp units
	expected uint64  // expected packets at the last report
	counted  uint64  // received packets at the last report
}

func (st *stream) update(seq uint16) {
	st.received++
	if !st.started {
		st.started, st.base, st.max = true, seq, seq
		return
	}
	if delta := seq - st.max; delta != 0 && delta < 0x8000 { // newer than max
		if seq < st.max {
			st.cycles += 1 << 16
		}
		st.max = seq
	}
}

// lost returns expected minus received, never below zero (duplicates can
// make received larger).
func (st *stream) lost() uint64 {
	expected := st.expectedPackets()
	if st.received >= expected {
		return 0
	}
	return expected - st.received
}

func (st *stream) expectedPackets() uint64 {
	return st.cycles + uint64(st.max) - uint64(st.base) + 1
}

// arrive updates the interarrival jitter with a packet's timestamp and
// arrival time, both on the 8 kHz clock (RFC 3550 section 6.4.1).
func (st *stream) arrive(timestamp, arrival uint32) {
	transit := arrival - timestamp
	if st.timed {
		d := math.Abs(float64(int32(transit - st.transit))) // #nosec G115 -- a difference of wrapping clocks
		st.jitter += (d - st.jitter) / 16
	}
	st.transit, st.timed = transit, true
}

// block returns the stream's report block and starts its next reporting
// interval (RFC 3550 appendix A.3). The cumulative loss can be negative
// with duplicates, within 24 bits.
func (st *stream) block(ssrc uint32) reportBlock {
	expected := st.expectedPackets()
	interval, received := expected-st.expected, st.received-st.counted
	st.expected, st.counted = expected, st.received
	var fraction uint8
	if interval > received {
		fraction = uint8(min(255, (interval-received)<<8/interval))
	}
	lost := min(max(int64(expected)-int64(st.received), -0x800000), 0x7FFFFF) // #nosec G115 -- packet counts stay far below 2^63
	return reportBlock{
		ssrc:     ssrc,
		fraction: fraction,
		lost:     int32(lost),
		highest:  uint32(st.cycles + uint64(st.max)), // #nosec G115 -- the extended sequence number wraps at 32 bits
		jitter:   uint32(st.jitter),
	}
}
