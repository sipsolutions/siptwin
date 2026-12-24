// Package rtp is siptwin's "level 1" media: one UDP socket that sends a
// 20 ms G.711 packet every 20 ms (silence or a 1 kHz tone) or sends back
// each datagram it receives, sends DTMF as RFC 4733 telephone-events
// (dtmf.go), counts the packets it receives per payload type, and decodes
// the DTMF digits among them.
//
// Two goroutines run for the session's lifetime: a reader, which also sends
// back the datagrams of an echo, and a ticker that sends silence, tone or
// DTMF while the session sends them. A mutex guards
// the sending state and the statistics.
package rtp

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"sync"
	"time"
)

// Mode says what a session sends.
type Mode string

const (
	Silence Mode = "silence"
	Tone    Mode = "tone" // 1 kHz
	Echo    Mode = "echo" // each received datagram, RTP or not, unchanged, as it arrives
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
	Tap     func(at time.Time, src, dst netip.AddrPort, datagram []byte)
}

// Session is one RTP endpoint.
type Session struct {
	conn      *net.UDPConn
	local     netip.AddrPort
	tap       func(at time.Time, src, dst netip.AddrPort, datagram []byte)
	done      chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup

	mu        sync.Mutex // guards the fields below
	dst       netip.AddrPort
	pt        uint8
	eventPT   uint8 // the payload type of telephone-event; 0 when there is none
	mode      Mode
	sending   bool
	ssrc      uint32
	seq       uint16
	timestamp uint32
	marker    bool
	sent      uint64
	lastSrc   netip.AddrPort
	streams   map[uint32]*stream // receive statistics per SSRC
	types     map[uint8]uint64   // packets received per payload type
	events    []receivedEvent    // received DTMF in timestamp order per SSRC
	dtmf      *dtmfSend          // nil when no digits are queued
}

// New opens the session's socket and starts its reader.
func New(opts Options) (*Session, error) {
	bind := opts.Bind
	if !bind.IsValid() {
		bind = netip.IPv4Unspecified()
	}
	conn, err := listen(bind, opts.Port)
	if err != nil {
		return nil, err
	}
	port := conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	// Unpredictable initial values, as RFC 3550 section 5.1 recommends.
	var r [10]byte
	rand.Read(r[:])
	s := &Session{
		conn:      conn,
		local:     netip.AddrPortFrom(opts.LocalIP, port),
		tap:       opts.Tap,
		done:      make(chan struct{}),
		ssrc:      binary.BigEndian.Uint32(r[0:]),
		seq:       binary.BigEndian.Uint16(r[4:]),
		timestamp: binary.BigEndian.Uint32(r[6:]),
		streams:   make(map[uint32]*stream),
		types:     make(map[uint8]uint64),
	}
	s.wg.Go(s.read)
	s.wg.Go(s.tick)
	return s, nil
}

// listen binds the given port, or a free even port when port is 0
// (RFC 3550 puts RTP on even ports).
func listen(ip netip.Addr, port int) (*net.UDPConn, error) {
	if port < 0 || port > 0xFFFF {
		return nil, fmt.Errorf("rtp: port %d is out of range", port)
	}
	if port != 0 {
		conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(port))))
		if err != nil {
			return nil, fmt.Errorf("rtp: cannot bind port %d: %w", port, err)
		}
		return conn, nil
	}
	for range 50 {
		conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)))
		if err != nil {
			return nil, fmt.Errorf("rtp: cannot bind: %w", err)
		}
		if conn.LocalAddr().(*net.UDPAddr).Port%2 == 0 {
			return conn, nil
		}
		_ = conn.Close()
	}
	return nil, errors.New("rtp: no free even port")
}

func (s *Session) Port() int { return int(s.local.Port()) }

// Start sends to dst with payload type pt (PCMU or PCMA). eventPT is the
// payload type of telephone-event, for DTMF, or 0 when the SDP has none.
// On a running session it only changes the destination, payload types
// and mode.
func (s *Session) Start(dst netip.AddrPort, pt, eventPT uint8, mode Mode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.sending {
		s.marker = true // the first packet of a talkspurt
	}
	s.dst, s.pt, s.eventPT, s.mode, s.sending = dst, pt, eventPT, mode, true
}

// Stop stops sending. Receiving and counting go on.
func (s *Session) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sending = false
}

// Close stops the goroutines and closes the socket. It may be called more
// than once.
func (s *Session) Close() {
	s.closeOnce.Do(func() {
		close(s.done)
		_ = s.conn.Close() // unblocks the reader
	})
	s.wg.Wait()
}

// Stats are what a session sent and received.
type Stats struct {
	Sent     uint64
	Received uint64
	Lost     uint64         // packets missing, per SSRC as in RFC 3550 A.3
	Source   netip.AddrPort // where the last packet came from
	// PayloadTypes counts the packets received per payload type.
	PayloadTypes map[uint8]uint64
	// Digits are the DTMF digits received as telephone-events of the
	// payload type Start was given.
	Digits string
}

func (s *Session) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Stats{Sent: s.sent, Source: s.lastSrc, PayloadTypes: maps.Clone(s.types), Digits: s.digitsLocked()}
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
		case <-ticker.C:
			s.mu.Lock()
			s.tickLocked()
			s.mu.Unlock()
		}
	}
}

// tickLocked sends what is due every 20 ms: the next DTMF step while
// digits are queued, else silence or tone while the session sends them.
func (s *Session) tickLocked() {
	if s.dtmf != nil {
		s.sendDTMFLocked()
	} else if s.sending && s.mode != Echo {
		s.sendAudioLocked(payload(s.mode, s.pt))
	}
}

// sendAudioLocked sends 20 ms of silence or tone. The timestamp then
// moves on by its samples.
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
	binary.BigEndian.PutUint32(packet[8:], s.ssrc)
	copy(packet[12:], body)
	if _, err := s.conn.WriteToUDPAddrPort(packet, s.dst); err != nil {
		return
	}
	s.seq++
	s.sent++
	if s.tap != nil {
		s.tap(time.Now(), s.local, s.dst, packet)
	}
}

// echoLocked sends a received datagram to the destination as it is, RTP or
// not: same bytes and timing.
func (s *Session) echoLocked(datagram []byte) {
	if _, err := s.conn.WriteToUDPAddrPort(datagram, s.dst); err != nil {
		return
	}
	s.sent++
	if s.tap != nil {
		s.tap(time.Now(), s.local, s.dst, bytes.Clone(datagram))
	}
}

// read is the reader goroutine. An echo sends back every datagram, whole:
// the buffer holds the largest UDP payload. Only RTP counts in the stats.
func (s *Session) read() {
	buf := make([]byte, 0xFFFF)
	for {
		n, src, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return // the socket was closed
		}
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		datagram := buf[:n]
		if s.tap != nil {
			s.tap(time.Now(), src, s.local, bytes.Clone(datagram))
		}
		s.mu.Lock()
		if s.sending && s.mode == Echo {
			s.echoLocked(datagram)
		}
		if p, ok := parsePacket(datagram); ok {
			s.lastSrc = src
			in := s.streams[p.ssrc]
			if in == nil {
				in = &stream{}
				s.streams[p.ssrc] = in
			}
			in.update(p.seq)
			s.types[p.pt]++
			if s.eventPT != 0 && p.pt == s.eventPT {
				s.receiveEventLocked(p)
			}
		}
		s.mu.Unlock()
	}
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

// stream holds the receive statistics of one SSRC (RFC 3550 A.1 and A.3,
// without the probation step).
type stream struct {
	started  bool
	base     uint16 // first sequence number
	max      uint16 // highest sequence number
	cycles   uint64 // sequence number wrap-arounds, times 65536
	received uint64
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
	expected := st.cycles + uint64(st.max) - uint64(st.base) + 1
	if st.received >= expected {
		return 0
	}
	return expected - st.received
}
