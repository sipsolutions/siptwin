package gen

import (
	"fmt"
	"slices"

	"siptwin/internal/sdp"
)

// rtpBefore stops RTP before the UA sends BYE or CANCEL.
func rtpBefore(s *step) []string {
	if method := s.msg.SIP.Method(); method == "BYE" || method == "CANCEL" {
		return rtpStop(s)
	}
	return nil
}

// rtpAfter starts or retargets RTP when s completes an offer/answer
// exchange. The destination always comes from the live peer SDP.
func rtpAfter(s *step) []string {
	if endsMedia(s) {
		return rtpStop(s)
	}
	offer := offerOf(s)
	if offer == nil {
		return nil
	}
	offered, _ := sdp.Parse(string(offer.msg.SIP.Body)).Audio()
	answered, _ := sdp.Parse(string(s.msg.SIP.Body)).Audio()
	if offered == nil || answered == nil || !slices.Contains(offered.Formats(), answered.G711()) {
		if s.ua.flow.rtpStarted {
			return rtpStop(s)
		}
		return []string{fmt.Sprintf("-- warning: frame %d has no negotiated PCMU/PCMA audio stream, so RTP is not started", s.msg.Frame)}
	}

	target, codec := s, ""
	if s.sent {
		// The live offer may include codecs the UA's answer declined.
		target = offer
		codec = ", codec = " + luaQuote(answered.G711())
	}
	s.ua.flow.rtpStarted = true
	target.used = true
	return []string{fmt.Sprintf("%s.rtp:start { to = %s.sdp, send = \"silence\"%s }", s.ua.name, target.name, codec)}
}

// offerOf returns the SDP offer answered by s, in either direction
// (RFC 6337 section 2.2). An unreliable 1xx can also start early media.
func offerOf(s *step) *step {
	m, req := s.msg.SIP, s.request
	if req == nil || !m.HasSDP() {
		return nil
	}
	if m.IsRequest() {
		// An ACK or PRACK can answer a late offer only when the
		// INVITE had no SDP. A failure response is never an offer.
		resp := s.response
		if resp != nil && !req.msg.SIP.HasSDP() && resp.msg.SIP.StatusCode() < 300 && resp.msg.SIP.HasSDP() {
			return resp
		}
		return nil
	}

	code := m.StatusCode()
	if code <= 100 || code >= 300 || !req.msg.SIP.HasSDP() {
		return nil
	}
	switch req.msg.SIP.Method() {
	case "INVITE":
		return req
	case "UPDATE":
		if code >= 200 {
			return req
		}
	case "PRACK":
		// PRACK can make a new offer when the reliable response
		// already answered the INVITE.
		if code >= 200 && req.response != nil && offerOf(req.response) != nil {
			return req
		}
	}
	return nil
}

// rtpStop stops a running stream once.
func rtpStop(s *step) []string {
	if !s.ua.flow.rtpStarted {
		return nil
	}
	s.ua.flow.rtpStarted = false
	return []string{s.ua.name + ".rtp:stop()"}
}

// endsMedia reports whether step s ends the UA's media: a BYE or
// CANCEL it receives, or a final failure response to the initial INVITE
// either way. A failed re-INVITE leaves the call and its media as they were.
func endsMedia(s *step) bool {
	m := s.msg.SIP
	if !s.sent && (m.Method() == "BYE" || m.Method() == "CANCEL") {
		return true
	}
	if m.StatusCode() < 300 || s.request == nil {
		return false
	}
	req := s.request.msg.SIP
	return req.Method() == "INVITE" && req.ToTag() == ""
}
