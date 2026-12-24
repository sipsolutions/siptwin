package gen

import (
	"fmt"

	"siptwin/internal/sdp"
)

// endsCall distinguishes cancellation of the initial INVITE from
// cancellation of a re-INVITE, which leaves the session in place.
func endsCall(s *step) bool {
	m := s.msg.SIP
	return m.Method() == "BYE" || (m.Method() == "CANCEL" && m.ToTag() == "")
}

// rtpAfter starts or retargets RTP when s completes an offer/answer
// exchange. The destination always comes from the live peer SDP.
func rtpAfter(s *step) []string {
	if (!s.sent && endsCall(s)) || failedInitialInvite(s) {
		return rtpStop(s)
	}
	offer := offerOf(s)
	if offer == nil {
		return nil
	}
	peer, local := s, offer
	if s.sent {
		peer, local = offer, s
	}
	ours := sdp.Parse(string(local.msg.SIP.Body))
	theirs := sdp.Parse(string(peer.msg.SIP.Body))
	audio, remote, _ := ours.AudioWith(theirs)
	if audio == nil {
		if s.ua.flow.rtpStarted {
			return rtpStop(s)
		}
		return []string{fmt.Sprintf("-- warning: frame %d has no negotiated PCMU/PCMA audio stream, so RTP is not started", s.msg.Frame)}
	}

	localDir, remoteDir := ours.Direction(audio), theirs.Direction(remote)
	if localDir == "recvonly" || localDir == "inactive" || remoteDir == "sendonly" || remoteDir == "inactive" {
		return rtpStop(s)
	}
	s.ua.flow.rtpStarted = true
	peer.used, local.used = true, true
	return []string{fmt.Sprintf("%s.rtp:start { remote_sdp = %s.sdp, local_sdp = %s.sdp, send = \"silence\" }", s.ua.name, peer.name, local.name)}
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
		if resp == nil || req.msg.SIP.HasSDP() || resp.msg.SIP.StatusCode() >= 300 {
			return nil
		}
		if resp.msg.SIP.HasSDP() && !earlierReliableSDP(resp) {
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
		if !earlierReliableSDP(s) {
			return req
		}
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

// earlierReliableSDP reports whether this fork already exchanged SDP in
// a reliable provisional response. Later INVITE responses cannot undo
// media negotiated by PRACK or UPDATE (RFC 6337 section 3.1).
func earlierReliableSDP(resp *step) bool {
	for _, p := range resp.ua.flow.history {
		if p == resp {
			break
		}
		if p.request != resp.request {
			continue
		}
		m := p.msg.SIP
		if m.ToTag() == resp.msg.SIP.ToTag() && m.HasSDP() && m.ReliableRSeq() != 0 {
			return true
		}
	}
	return false
}

// rtpStop stops a running stream once.
func rtpStop(s *step) []string {
	if !s.ua.flow.rtpStarted {
		return nil
	}
	s.ua.flow.rtpStarted = false
	return []string{s.ua.name + ".rtp:stop()"}
}

// failedInitialInvite excludes failed re-INVITEs, which leave media running.
func failedInitialInvite(s *step) bool {
	if s.msg.SIP.StatusCode() < 300 || s.request == nil {
		return false
	}
	req := s.request.msg.SIP
	return req.Method() == "INVITE" && req.ToTag() == ""
}
