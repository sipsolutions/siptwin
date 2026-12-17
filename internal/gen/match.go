package gen

import "slices"

// How gen pairs the messages of a UA's history. Each search goes newest
// first through the steps before s.

// requestOf returns the request that the response s answers: the one
// going the other way in the same transaction (sip.TxKey), or nil.
func requestOf(s *step) *step {
	key := s.msg.SIP.TxKey()
	for _, p := range slices.Backward(s.ua.flow.history) {
		if p.sent != s.sent && p.msg.SIP.IsRequest() && p.msg.SIP.TxKey() == key {
			return p
		}
	}
	return nil
}

// inviteOf returns the INVITE that the ACK or CANCEL s refers to: the same
// direction, Call-ID and CSeq number. A CANCEL shares the INVITE's branch,
// but the ACK of a 2xx does not.
func inviteOf(s *step) *step {
	m := s.msg.SIP
	n, _ := m.CSeq()
	for _, p := range slices.Backward(s.ua.flow.history) {
		if pn, _ := p.msg.SIP.CSeq(); p.sent == s.sent && p.msg.SIP.Method() == "INVITE" && p.msg.SIP.CallID() == m.CallID() && pn == n {
			return p
		}
	}
	return nil
}

// finalOf returns the last final response to invite, or nil.
func finalOf(invite *step) *step {
	key := invite.msg.SIP.TxKey()
	for _, p := range slices.Backward(invite.ua.flow.history) {
		if p.sent != invite.sent && p.msg.SIP.StatusCode() >= 200 && p.msg.SIP.TxKey() == key {
			return p
		}
	}
	return nil
}
