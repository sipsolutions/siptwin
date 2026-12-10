package gen

import (
	"fmt"
	"slices"

	"siptwin/internal/sdp"
	"siptwin/internal/sip"
)

// rtpBefore returns the code to run before the agent sends step s: RTP
// stops before a BYE or CANCEL the agent sends.
func (g *generator) rtpBefore(s *step) []string {
	f := g.flows[s.agent]
	method := s.msg.SIP.Method()
	if !f.rtpStarted || (method != "BYE" && method != "CANCEL") {
		return nil
	}
	f.rtpStarted = false
	return []string{s.agent.name + ".rtp:stop()"}
}

// rtpAfter returns the code to run after step s: RTP starts when s
// completes an offer/answer exchange, and stops when s ends the call.
func (g *generator) rtpAfter(s *step) []string {
	f := g.flows[s.agent]
	m := s.msg.SIP
	var code []string
	if m.HasSDP() {
		if s.sent {
			f.audio = audioOf(m) != nil
		}
		if target := g.offerAnswered(s); target != nil && f.audio {
			code = append(code, g.rtpStart(s, target))
		}
	}
	if f.rtpStarted && endsMedia(s) {
		f.rtpStarted = false
		code = append(code, s.agent.name+".rtp:stop()")
	}
	return code
}

// offerAnswered returns the step that holds the SUT's SDP when step s
// completes an offer/answer exchange, or nil.
func (g *generator) offerAnswered(s *step) *step {
	m := s.msg.SIP
	switch {
	case s.sent && !m.IsRequest(): // the agent answers an offer in the SUT's request
		if req := g.answeredRequest(s); req != nil && req.msg.SIP.HasSDP() {
			return req
		}
	case s.sent && m.Method() == "ACK": // the agent answers an offer in the SUT's 2xx
		return g.lastSDPResponse(s)
	case !s.sent && !m.IsRequest(): // the SUT answers the agent's offer
		if req := g.sentRequest(s); req != nil && req.msg.SIP.HasSDP() {
			return s
		}
	case !s.sent && m.Method() == "ACK": // the SUT answers, in its ACK, the offer of the agent's 2xx
		return s
	}
	return nil
}

// rtpStart writes the rtp:start call, or a warning when the SUT's SDP has
// no PCMU/PCMA audio stream.
func (g *generator) rtpStart(s *step, target *step) string {
	media := audioOf(target.msg.SIP)
	if media == nil || !slices.ContainsFunc(media.Formats(), func(f string) bool { return f == "0" || f == "8" }) {
		return fmt.Sprintf("-- warning: frame %d has no PCMU/PCMA audio stream, so RTP is not started", target.msg.Frame)
	}
	g.flows[s.agent].rtpStarted = true
	g.used[target] = true
	return fmt.Sprintf("%s.rtp:start { to = %s.sdp, send = \"silence\" }", s.agent.name, target.name)
}

// endsMedia reports whether step s ends the agent's media: a BYE or
// CANCEL it receives, or a final failure response to INVITE either way.
func endsMedia(s *step) bool {
	m := s.msg.SIP
	if !s.sent && (m.Method() == "BYE" || m.Method() == "CANCEL") {
		return true
	}
	_, method := m.CSeq()
	return m.StatusCode() >= 300 && method == "INVITE"
}

// answeredRequest returns the received request that the agent's response
// s answers: same Call-ID, CSeq and top Via branch.
func (g *generator) answeredRequest(s *step) *step {
	m := s.msg.SIP
	for _, r := range g.flows[s.agent].received() {
		req := r.msg.SIP
		if req.IsRequest() && req.CallID() == m.CallID() && req.Get("CSeq") == m.Get("CSeq") && req.Branch() == m.Branch() {
			return r
		}
	}
	return nil
}

// sentRequest returns the agent's request that the received response s
// answers.
func (g *generator) sentRequest(s *step) *step {
	m := s.msg.SIP
	for _, p := range slices.Backward(g.flows[s.agent].history) {
		req := p.msg.SIP
		if p.sent && req.IsRequest() && req.CallID() == m.CallID() && req.Get("CSeq") == m.Get("CSeq") {
			return p
		}
	}
	return nil
}

// lastSDPResponse returns the received 2xx with SDP that the agent's ACK
// s acknowledges.
func (g *generator) lastSDPResponse(s *step) *step {
	n, _ := s.msg.SIP.CSeq()
	for _, r := range g.flows[s.agent].received() {
		m := r.msg.SIP
		if rn, method := m.CSeq(); !m.IsRequest() && m.CallID() == s.msg.SIP.CallID() && rn == n && method == "INVITE" && m.HasSDP() {
			return r
		}
	}
	return nil
}

// audioOf returns the audio stream of a message's SDP, or nil.
func audioOf(m *sip.Message) *sdp.Media {
	if !m.HasSDP() {
		return nil
	}
	media, _ := sdp.Parse(string(m.Body)).Audio()
	return media
}
