package gen

import (
	"slices"
	"strconv"
	"strings"
)

// match pairs s with earlier messages of this UA. Message builders, header
// references and media negotiation all use the same pairs.
func match(s *step) {
	m := s.msg.SIP
	switch m.Method() {
	case "ACK", "PRACK":
		s.response = acknowledged(s)
		if s.response != nil {
			s.request = s.response.request
		}
	case "", "CANCEL":
		key, sent := m.TxKey(), !s.sent
		if m.Method() == "CANCEL" {
			// A CANCEL follows the INVITE and reuses its branch.
			key.Method, sent = "INVITE", s.sent
		}
		for _, p := range slices.Backward(s.ua.flow.history) {
			if p.sent == sent && p.msg.SIP.IsRequest() && p.msg.SIP.TxKey() == key {
				s.request = p
				return
			}
		}
	}
}

// acknowledged finds the INVITE response in the dialog of an ACK or
// PRACK. Forks can share the INVITE transaction but have different To tags.
// A PRACK identifies its provisional response by RAck (RFC 3262 section 7.2).
func acknowledged(s *step) *step {
	m := s.msg.SIP
	n, _ := m.CSeq()
	var rseq string
	if m.Method() == "PRACK" {
		fields := strings.Fields(m.Get("RAck"))
		if len(fields) != 3 || fields[2] != "INVITE" {
			return nil
		}
		var err error
		n, err = strconv.Atoi(fields[1])
		if err != nil {
			return nil
		}
		rseq = fields[0]
	}
	for _, p := range slices.Backward(s.ua.flow.history) {
		resp := p.msg.SIP
		if p.sent == s.sent || resp.IsRequest() || resp.CallID() != m.CallID() ||
			resp.FromTag() != m.FromTag() || resp.ToTag() != m.ToTag() {
			continue
		}
		if cseq, method := resp.CSeq(); cseq != n || method != "INVITE" {
			continue
		}
		code := resp.StatusCode()
		if rseq != "" {
			if code > 100 && code < 200 && resp.Requires("100rel") && resp.Get("RSeq") == rseq {
				return p
			}
		} else if code >= 200 && (code < 300 || resp.Branch() == m.Branch()) {
			return p
		}
	}
	return nil
}
