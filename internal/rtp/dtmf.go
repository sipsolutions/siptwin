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

// dtmfStep is what one 20 ms tick sends while digits are queued.
type dtmfStep struct {
	event []byte // a telephone-event payload; nil for audio, between two digits
	start bool   // the first packet of the event: the marker bit, and a new timestamp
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
	}
	pauseAudio := make([]dtmfStep, max(ticks(pause)-endRepeats, 0))
	var steps []dtmfStep
	for i, d := range digits {
		code := strings.IndexRune(dtmfDigits, unicode.ToUpper(d))
		if code < 0 {
			return nil, fmt.Errorf("%q is not a DTMF digit (0-9, *, #, A-D)", d)
		}
		if i > 0 {
			steps = append(steps, pauseAudio...)
		}
		steps = append(steps, digitSteps(byte(code), ticks(duration))...) // #nosec G115 -- an index in dtmfDigits, below 16
	}
	s.dtmf = steps
	s.dtmfDone = make(chan struct{})
	return s.dtmfDone, nil
}

// digitSteps returns the steps of a digit that lasts n ticks: n packets
// whose duration grows by 20 ms, the last one with the E bit, then the
// repeats of that last packet.
func digitSteps(code byte, n int) []dtmfStep {
	var steps []dtmfStep
	var duration uint16
	for i := range n {
		duration += samplesPerPacket
		steps = append(steps, dtmfStep{event: eventPayload(code, i == n-1, duration), start: i == 0})
	}
	end := steps[n-1].event
	for range endRepeats {
		steps = append(steps, dtmfStep{event: end})
	}
	return steps
}

// sendDTMFStepLocked sends the next step of the queued digits: a
// telephone-event packet, or audio between two digits. The timestamp
// moves on by 20 ms either way, so the audio after the digits carries on.
func (s *Session) sendDTMFStepLocked() {
	step := s.dtmf[0]
	s.dtmf = s.dtmf[1:]
	if step.event == nil {
		s.sendAudioLocked(payload(s.mode, s.pt))
	} else {
		if step.start {
			s.eventTS = s.timestamp
		}
		s.sendLocked(s.eventPT, step.start, s.eventTS, step.event)
		s.timestamp += samplesPerPacket
	}
	if len(s.dtmf) == 0 {
		close(s.dtmfDone)
	}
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
func ticks(d time.Duration) int {
	return int((d + packetInterval - 1) / packetInterval)
}
