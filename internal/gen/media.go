package gen

import (
	"fmt"

	"siptwin/internal/sdp"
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
// when s ends the call. SDP in a failure response is ignored, because a
// rejected offer leaves the session as it was (RFC 3261 section 14.1).
func rtpAfter(s *step) []string {
	f := s.ua.flow
	m := s.msg.SIP
	var code []string
	if m.HasSDP() && m.StatusCode() < 300 {
		media, _ := sdp.Parse(string(m.Body)).Audio()
		if s.sent {
			f.audio = media != nil
		}
		if target := offerAnswered(s); target != nil {
			switch {
			case f.rtpStarted && (!f.audio || media == nil):
				f.rtpStarted = false
				code = append(code, s.ua.name+".rtp:stop()")
			case f.audio:
				code = append(code, rtpStart(s, target, media))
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
		if req := requestOf(s); req != nil && req.msg.SIP.HasSDP() {
			return req
		}
	case s.sent && m.Method() == "ACK": // the UA answers an offer in the SUT's 2xx
		if invite := inviteOf(s); invite != nil {
			if resp := finalOf(invite); resp != nil && resp.msg.SIP.HasSDP() {
				return resp
			}
		}
	case !s.sent && !m.IsRequest(): // the SUT answers the UA's offer
		if req := requestOf(s); req != nil && req.msg.SIP.HasSDP() {
			return s
		}
	case !s.sent && m.Method() == "ACK": // the SUT answers, in its ACK, the offer of the UA's 2xx
		return s
	}
	return nil
}

// rtpStart writes the rtp:start call, or a warning when the negotiated SDP
// has no PCMU/PCMA audio stream.
func rtpStart(s, target *step, media *sdp.Media) string {
	if media == nil {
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
	req := requestOf(s)
	return req == nil || req.msg.SIP.ToTag() == ""
}
