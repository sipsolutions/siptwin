package rtp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
)

// dtmfDigits are the DTMF digits in the order of their RFC 4733 event
// codes (section 3.2): the code of a digit is its index.
const dtmfDigits = "0123456789*#ABCD"

// maxDigit is the longest digit: the duration of a telephone-event counts
// samples on 16 bits, at most 65535 samples (8.19 s).
const maxDigit = 8 * time.Second

// endRepeats is how many times the end packet of a digit is sent again:
// three times in all (RFC 4733 section 2.5.1.4). The repeats take the
// first ticks of the pause that follows the digit.
const endRepeats = 2

// dtmfSend queues one event code per digit. All counts are in 20 ms ticks.
type dtmfSend struct {
	codes     []byte
	duration  int64  // length of each digit, excluding end repeats
	pause     int64  // audio between digits, after the end repeats
	sent      int64  // packets of this digit sent, including end repeats
	audioLeft int64  // audio ticks left before the next digit
	timestamp uint32 // shared by all packets of the current digit
	done      chan struct{}
}

// DTMF sends digits (0-9, *, #, A-D) as RFC 4733 telephone-events, in
// place of the audio. Each digit lasts duration, and pause separates two
// digits, with audio meanwhile. The repeats of a digit's end packet take
// the first 40 ms of the pause, so a pause is at least 40 ms.
//
// DTMF returns a channel that is closed once the last packet is sent.
func (s *Session) DTMF(digits string, duration, pause time.Duration) (<-chan struct{}, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case !s.sending || s.mode == Echo:
		return nil, errors.New("start the stream first, with silence or tone")
	case s.eventPT == 0:
		return nil, errors.New("the SDP has no telephone-event")
	case digits == "":
		return nil, errors.New("no digits")
	case duration < packetInterval || duration > maxDigit:
		return nil, fmt.Errorf("a digit lasts from 20 to %d ms", maxDigit.Milliseconds())
	case pause < endRepeats*packetInterval:
		return nil, errors.New("pause must be at least 40 ms")
	}
	codes := make([]byte, 0, len(digits))
	for _, d := range digits {
		code := strings.IndexRune(dtmfDigits, unicode.ToUpper(d))
		if code < 0 {
			return nil, fmt.Errorf("%q is not a DTMF digit (0-9, *, #, A-D)", d)
		}
		codes = append(codes, byte(code)) // #nosec G115 -- an index in dtmfDigits, below 16
	}
	s.dtmf = &dtmfSend{
		codes:    codes,
		duration: ticks(duration),
		pause:    ticks(pause) - endRepeats,
		done:     make(chan struct{}),
	}
	return s.dtmf.done, nil
}

// sendDTMFLocked sends one event packet or one tick of audio between
// digits. The audio clock advances even while the event timestamp stays put.
func (s *Session) sendDTMFLocked() {
	d := s.dtmf
	if d.audioLeft > 0 {
		d.audioLeft--
		s.sendAudioLocked(payload(s.mode, s.pt))
		return
	}
	if d.sent == 0 {
		d.timestamp = s.timestamp
	}
	d.sent++
	samples := min(d.sent, d.duration) * samplesPerPacket
	event := eventPayload(d.codes[0], d.sent >= d.duration, uint16(samples)) // #nosec G115 -- maxDigit is 64000 samples
	s.sendLocked(s.eventPT, d.sent == 1, d.timestamp, event)
	s.timestamp += samplesPerPacket

	if d.sent < d.duration+endRepeats {
		return
	}
	d.codes = d.codes[1:]
	if len(d.codes) == 0 {
		s.dtmf = nil
		close(d.done)
		return
	}
	d.sent, d.audioLeft = 0, d.pause
}

// eventPayload returns a telephone-event payload (RFC 4733 section 2.3):
// the event code, the E bit at the end of the event, a volume of 10
// (-10 dBm0), and the duration in samples.
func eventPayload(code byte, end bool, duration uint16) []byte {
	b := []byte{code, 10, 0, 0}
	if end {
		b[1] |= 0x80
	}
	binary.BigEndian.PutUint16(b[2:], duration)
	return b
}

// A telephone-event's reports share its start timestamp (RFC 4733 section 2.2.1).
type receivedEvent struct {
	ssrc, timestamp uint32
	digit           byte
}

// receiveEventLocked records each digit once, in timestamp order per SSRC.
// Ignore incomplete payloads, non-DTMF events and zero-duration reports.
//
// Two rare cases are not decoded as sent: a digit longer than 8.19 s
// comes in segments with their own timestamps (section 2.5.1.3) and
// counts once per segment, and a packet that packs several events
// (section 2.5.1.5) counts only its first.
func (s *Session) receiveEventLocked(p packet) {
	if len(p.payload) == 0 || len(p.payload)%4 != 0 {
		return
	}
	code, duration := p.payload[0], binary.BigEndian.Uint16(p.payload[2:])
	if int(code) >= len(dtmfDigits) || duration == 0 {
		return
	}

	// Most packets update the last event or start the next one. Only
	// compare timestamps from the same source, allowing for wraparound.
	at := len(s.events)
	for i := len(s.events) - 1; i >= 0; i-- {
		prev := s.events[i]
		if prev.ssrc != p.ssrc {
			continue
		}
		if prev.timestamp == p.timestamp {
			return
		}
		if p.timestamp-prev.timestamp < 1<<31 {
			break
		}
		at = i
	}
	s.events = slices.Insert(s.events, at, receivedEvent{p.ssrc, p.timestamp, dtmfDigits[code]})
}

func (s *Session) digitsLocked() string {
	var digits strings.Builder
	digits.Grow(len(s.events))
	for _, event := range s.events {
		digits.WriteByte(event.digit)
	}
	return digits.String()
}

// ticks returns how many 20 ms ticks d lasts, rounded up.
func ticks(d time.Duration) int64 {
	return 1 + int64((d-1)/packetInterval)
}
