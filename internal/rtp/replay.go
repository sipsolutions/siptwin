package rtp

import (
	"net/netip"
	"time"
)

// Recorded is a datagram of a capture, At after its first one.
type Recorded struct {
	At       time.Duration
	Datagram []byte
}

// Replay starts as Start does, sending the datagrams of file from the
// RTP port as they are, each At after the first start, and nothing in
// between or after the last. The datagrams keep their clock, as a WAV
// file does: those due while the session is stopped are skipped, and
// replaying the file the session replays already resumes it at the
// current time. They count in Stats.Sent, or as RTCP with rtcp-mux. Once
// RTP of the file goes out, the reports describe its source: its SSRC,
// what the replay sent of it and its clock.
func (s *Session) Replay(dst netip.AddrPort, pt, eventPT uint8, file string, datagrams []Recorded) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mode != Replay || s.file != file {
		s.file = file
		s.replays++
		n, start := s.replays, time.Now()
		s.wg.Go(func() { s.replay(n, start, datagrams) })
	}
	s.startLocked(dst, pt, eventPT, Replay)
}

// replay is the goroutine of one replayed file. It ends after the last
// datagram, at Close, or once another start replaces the file.
func (s *Session) replay(n int, start time.Time, datagrams []Recorded) {
	for _, d := range datagrams {
		select {
		case <-s.done:
			return
		case <-time.After(time.Until(start.Add(d.At))):
		}
		s.mu.Lock()
		current := s.replays == n && s.mode == Replay
		if current && s.sending && s.forwardLocked(s.conn, s.local, s.dst, d.Datagram) {
			s.replayedLocked(d.Datagram, time.Now())
		}
		s.mu.Unlock()
		if !current {
			return
		}
	}
}
