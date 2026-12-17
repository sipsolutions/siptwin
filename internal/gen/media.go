package gen

import (
	"fmt"
	"slices"

	"siptwin/internal/sdp"
	"siptwin/internal/sip"
)

// rtpBefore returns the code to run before the UA sends step s: RTP
// stops before a BYE or CANCEL the UA sends.
func rtpBefore(s *step) []string {
	f := s.ua.flow
	method := s.msg.SIP.Method()
	if !f.rtpStarted || (method != "BYE" && method != "CANCEL") {
		return nil
	}
	f.rtpStarted = false
	return []string{s.ua.name + ".rtp:stop()"}
}

// rtpAfter returns the code to run after step s: RTP starts when s
// completes an offer/answer exchange with audio, stops when the exchange
// turns audio off (port 0, as when a call switches to T.38), and stops
// when s ends the call.
func rtpAfter(s *step) []string {
	f := s.ua.flow
	m := s.msg.SIP
	var code []string
	if m.HasSDP() {
		if s.sent {
			f.audio = audioOf(m) != nil
		}
		if target := offerAnswered(s); target != nil {
			switch {
			case f.rtpStarted && (!f.audio || audioOf(m) == nil):
				f.rtpStarted = false
				code = append(code, s.ua.name+".rtp:stop()")
			case f.audio:
				code = append(code, rtpStart(s, target))
			}
		}
	}
	if f.rtpStarted && endsMedia(s) {
		f.rtpStarted = false
		code = append(code, s.ua.name+".rtp:stop()")
	}
	return code
}

// offerAnswered returns the step that holds the SUT's SDP when step s
// completes an offer/answer exchange, or nil.
func offerAnswered(s *step) *step {
	m := s.msg.SIP
	switch {
	case s.sent && !m.IsRequest(): // the UA answers an offer in the SUT's request
		if req := answeredRequest(s); req != nil && req.msg.SIP.HasSDP() {
			return req
		}
	case s.sent && m.Method() == "ACK": // the UA answers an offer in the SUT's 2xx
		if resp := finalResponse(s); resp != nil && resp.msg.SIP.HasSDP() {
			return resp
		}
	case !s.sent && !m.IsRequest(): // the SUT answers the UA's offer
		if req := sentRequest(s); req != nil && req.msg.SIP.HasSDP() {
			return s
		}
	case !s.sent && m.Method() == "ACK": // the SUT answers, in its ACK, the offer of the UA's 2xx
		return s
	}
	return nil
}

// rtpStart writes the rtp:start call, or a warning when the negotiated SDP
// has no PCMU/PCMA audio stream.
func rtpStart(s *step, target *step) string {
	media := audioOf(s.msg.SIP)
	if media == nil || media.G711() == "" {
		return fmt.Sprintf("-- warning: frame %d has no negotiated PCMU/PCMA audio stream, so RTP is not started", s.msg.Frame)
	}
	s.ua.flow.rtpStarted = true
	target.used = true
	if s.sent {
		// The peer's live offer may differ from the captured offer.
		return fmt.Sprintf("%s.rtp:start { to = %s.sdp, send = \"silence\", codec = %s }", s.ua.name, target.name, luaQuote(media.G711()))
	}
	return fmt.Sprintf("%s.rtp:start { to = %s.sdp, send = \"silence\" }", s.ua.name, target.name)
}

// endsMedia reports whether step s ends the UA's media: a BYE or
// CANCEL it receives, or a final failure response to the initial INVITE
// either way. A failed re-INVITE leaves the call and its media as they were.
func endsMedia(s *step) bool {
	m := s.msg.SIP
	if !s.sent && (m.Method() == "BYE" || m.Method() == "CANCEL") {
		return true
	}
	if _, method := m.CSeq(); m.StatusCode() < 300 || method != "INVITE" {
		return false
	}
	req := sentRequest(s)
	if s.sent {
		req = answeredRequest(s)
	}
	return req == nil || req.msg.SIP.ToTag() == ""
}

// answeredRequest returns the received request that the UA's response
// s answers: same Call-ID, CSeq and top Via branch.
func answeredRequest(s *step) *step {
	m := s.msg.SIP
	for _, r := range s.ua.flow.received() {
		req := r.msg.SIP
		if req.IsRequest() && req.CallID() == m.CallID() && sameCSeq(req, m) && req.Branch() == m.Branch() {
			return r
		}
	}
	return nil
}

// sentRequest returns the UA's request that the received response s
// answers.
func sentRequest(s *step) *step {
	m := s.msg.SIP
	for _, p := range slices.Backward(s.ua.flow.history) {
		req := p.msg.SIP
		if p.sent && req.IsRequest() && req.CallID() == m.CallID() && sameCSeq(req, m) {
			return p
		}
	}
	return nil
}

// sameCSeq compares the parsed CSeq of two messages, so that the spacing
// of "1   INVITE" does not matter.
func sameCSeq(a, b *sip.Message) bool {
	n, method := a.CSeq()
	m, method2 := b.CSeq()
	return n == m && method == method2
}

// audioOf returns the audio stream of a message's SDP, or nil.
func audioOf(m *sip.Message) *sdp.Media {
	if !m.HasSDP() {
		return nil
	}
	media, _ := sdp.Parse(string(m.Body)).Audio()
	return media
}
