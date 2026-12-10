// Package rtp is siptwin's "level 1" media: one UDP socket that sends a
// 20 ms G.711 packet every 20 ms (silence, a 1 kHz tone, or an echo of
// what it receives) and counts the packets it receives.
//
// Two goroutines run per session: a reader for the session's lifetime,
// and a ticker while silence or tone is being sent. A mutex guards the
// sending state and the statistics.
package rtp

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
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
	Echo    Mode = "echo" // each received payload, under our own header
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

	mu         sync.Mutex // guards the fields below
	dst        netip.AddrPort
	pt         uint8
	mode       Mode
	sending    bool
	stopTicker chan struct{} // closed to stop the ticker goroutine; nil when none runs
	ssrc       uint32
	seq        uint16
	timestamp  uint32
	marker     bool
	sent       uint64
	lastSrc    netip.AddrPort
	streams    map[uint32]*stream // receive statistics per SSRC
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
	rand.Read(r[:]) // crypto/rand.Read never fails
	s := &Session{
		conn:      conn,
		local:     netip.AddrPortFrom(opts.LocalIP, port),
		tap:       opts.Tap,
		done:      make(chan struct{}),
		ssrc:      binary.BigEndian.Uint32(r[0:]),
		seq:       binary.BigEndian.Uint16(r[4:]),
		timestamp: binary.BigEndian.Uint32(r[6:]),
		streams:   make(map[uint32]*stream),
	}
	s.wg.Go(s.read)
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

// Start sends to dst with payload type pt (PCMU or PCMA). On a running
// session it only changes the destination, payload type and mode.
func (s *Session) Start(dst netip.AddrPort, pt uint8, mode Mode) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.sending {
		s.marker = true // the first packet of a talkspurt
	}
	s.dst, s.pt, s.mode, s.sending = dst, pt, mode, true
	s.stopTickerLocked()
	if mode != Echo {
		stop := make(chan struct{})
		s.stopTicker = stop
		s.wg.Go(func() { s.tick(stop) })
	}
}

// Stop stops sending. Receiving and counting go on.
func (s *Session) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sending = false
	s.stopTickerLocked()
}

func (s *Session) stopTickerLocked() {
	if s.stopTicker != nil {
		close(s.stopTicker)
		s.stopTicker = nil
	}
}

// Close stops the goroutines and closes the socket. It may be called more
// than once.
func (s *Session) Close() {
	s.Stop()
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
}

// Stats returns the session's statistics so far.
func (s *Session) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Stats{Sent: s.sent, Source: s.lastSrc}
	for _, in := range s.streams {
		st.Received += in.received
		st.Lost += in.lost()
	}
	return st
}

// tick is the ticker goroutine: one packet of silence or tone every 20 ms.
func (s *Session) tick(stop chan struct{}) {
	ticker := time.NewTicker(packetInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-s.done:
			return
		case <-ticker.C:
			s.mu.Lock()
			if s.sending {
				s.sendLocked(payload(s.mode, s.pt))
			}
			s.mu.Unlock()
		}
	}
}

// sendLocked sends one packet under our own header.
func (s *Session) sendLocked(body []byte) {
	packet := make([]byte, 12+len(body))
	packet[0] = 2 << 6 // version 2
	packet[1] = s.pt
	if s.marker {
		packet[1] |= 0x80
	}
	binary.BigEndian.PutUint16(packet[2:], s.seq)
	binary.BigEndian.PutUint32(packet[4:], s.timestamp)
	binary.BigEndian.PutUint32(packet[8:], s.ssrc)
	copy(packet[12:], body)
	if _, err := s.conn.WriteToUDPAddrPort(packet, s.dst); err != nil {
		return
	}
	s.seq++
	s.timestamp += uint32(len(body)) // #nosec G115 -- one datagram; G.711 has one byte per sample
	s.marker = false
	s.sent++
	if s.tap != nil {
		s.tap(time.Now(), s.local, s.dst, packet)
	}
}

// read is the reader goroutine.
func (s *Session) read() {
	buf := make([]byte, 2048)
	for {
		n, src, err := s.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return // the socket was closed
		}
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		packet := buf[:n]
		if s.tap != nil {
			s.tap(time.Now(), src, s.local, bytes.Clone(packet))
		}
		seq, ssrc, body, ok := parsePacket(packet)
		if !ok {
			continue
		}
		s.mu.Lock()
		s.lastSrc = src
		in := s.streams[ssrc]
		if in == nil {
			in = &stream{}
			s.streams[ssrc] = in
		}
		in.update(seq)
		if s.sending && s.mode == Echo {
			s.sendLocked(body)
		}
		s.mu.Unlock()
	}
}

// parsePacket returns the sequence number, SSRC and payload of an RTP
// packet. ok is false when the datagram is not RTP version 2.
func parsePacket(b []byte) (seq uint16, ssrc uint32, body []byte, ok bool) {
	if len(b) < 12 || b[0]>>6 != 2 {
		return 0, 0, nil, false
	}
	start := 12 + 4*int(b[0]&0x0F) // CSRC list
	if b[0]&0x10 != 0 {            // header extension
		if len(b) < start+4 {
			return 0, 0, nil, false
		}
		start += 4 + 4*int(binary.BigEndian.Uint16(b[start+2:]))
	}
	end := len(b)
	if b[0]&0x20 != 0 { // padding: the last byte counts the padding bytes
		end -= int(b[len(b)-1])
	}
	if start > end {
		return 0, 0, nil, false
	}
	return binary.BigEndian.Uint16(b[2:]), binary.BigEndian.Uint32(b[8:]), b[start:end], true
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
