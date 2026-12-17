package ua

import (
	"fmt"
	"net/netip"
	"slices"
	"time"

	"siptwin/internal/sip"
)

// call is an INVITE call of the UA, followed through the messages it sends
// and the messages the script takes, so that Hangup can end it. It keeps
// copies of the INVITE and its final response, because the script may
// edit the messages it holds.
type call struct {
	invite     *sip.Message   // the initial INVITE, sent or received
	uac        bool           // the UA sent the INVITE
	peer       netip.AddrPort // where the INVITE went, or came from
	got1xx     bool           // the UA received a provisional response to its INVITE
	final      *sip.Message   // the final response to the INVITE
	acked      bool           // the UA sent an ACK
	canceled   bool           // the UA sent a CANCEL
	bye        int            // the CSeq number of the UA's BYE; 0 before
	ended      bool           // the UA answered a BYE, or its BYE was answered
	cseq       int            // the highest CSeq number of the UA's requests
	unanswered *sip.Message   // a BYE or CANCEL of the SUT the UA did not answer yet
	from       netip.AddrPort // where unanswered came from
}

// up reports whether the call needs cleanup. An outgoing INVITE with no
// response needs neither a CANCEL nor a wait for a final response.
func (c *call) up() bool {
	switch {
	case c.unanswered != nil:
		return true
	case c.ended:
		return false
	case c.final == nil:
		return !c.uac || c.got1xx
	case c.uac && !c.acked:
		return true
	default:
		return is2xx(c.final)
	}
}

func is2xx(m *sip.Message) bool {
	return m.StatusCode() >= 200 && m.StatusCode() < 300
}

// track updates the UA's calls with a message it sent or the script took.
func (u *UA) track(m *sip.Message, sent bool, peer netip.AddrPort) {
	if m.IsRequest() && m.Method() == "INVITE" && m.ToTag() == "" {
		u.calls = append(u.calls, &call{invite: m.Clone(), uac: sent, peer: peer})
	}
	c := u.callOf(m.CallID())
	if c == nil {
		return
	}
	n, method := m.CSeq()

	if m.IsRequest() {
		if sent {
			c.cseq = max(c.cseq, n)
		}
		switch {
		case method == "ACK" && sent:
			c.acked = true
		case method == "CANCEL" && sent:
			c.canceled = true
		case method == "BYE" && sent:
			c.bye = n
		case method == "BYE" || method == "CANCEL":
			c.unanswered, c.from = m.Clone(), peer
		}
		return
	}

	if m.StatusCode() < 200 {
		if !sent && c.uac && m.TxKey() == c.invite.TxKey() {
			c.got1xx = true
		}
		return
	}
	if sent && c.unanswered != nil && method == c.unanswered.Method() {
		c.unanswered = nil
		c.ended = c.ended || method == "BYE"
	}
	inviteN, _ := c.invite.CSeq()
	switch {
	case method == "INVITE" && n == inviteN:
		c.final = m.Clone()
	case method == "BYE" && n == c.bye:
		c.ended = true
	}
}

// callOf returns the latest call with this Call-ID, or nil. An INVITE
// sent again after a challenge or a redirect starts a new call with the
// same Call-ID.
func (u *UA) callOf(callID string) *call {
	for _, c := range slices.Backward(u.calls) {
		if c.invite.CallID() == callID {
			return c
		}
	}
	return nil
}

// CallsUp reports whether a call needs cleanup. The first response to an
// outgoing INVITE may still be in the inbox when the script stops.
func (u *UA) CallsUp() bool {
	for _, c := range u.calls {
		if c.up() || (c.uac && c.final == nil && len(u.inbox) > 0) {
			return true
		}
	}
	return false
}

// Hangup ends the calls the UA left up, when a test file failed. In each
// call it sends, once:
//   - a 200 to a BYE or CANCEL of the SUT the script took but did not
//     answer;
//   - a CANCEL after a provisional response to the UA's pending INVITE;
//   - a 487 while an INVITE the UA received rings;
//   - the ACK of a final response to the UA's INVITE it did not
//     acknowledge;
//   - a BYE once the call is answered.
//
// It takes the messages already in the inbox first, so that a 200 the
// script never took is acknowledged and followed by a BYE rather than a
// CANCEL. It then waits until deadline for the answers, and answers a
// BYE or a CANCEL of the SUT with 200. It runs even after Ctrl-C: the
// deadline bounds it.
func (u *UA) Hangup(deadline time.Time) {
	timer := time.NewTimer(time.Until(deadline))
	defer timer.Stop()
	// Only Hangup consumes the inbox now. Drain the queued datagrams
	// without waiting for another message if the last one is stray.
	for range len(u.inbox) {
		u.take(<-u.inbox)
	}
	for {
		for _, c := range u.calls {
			u.end(c)
		}
		if !u.CallsUp() {
			return
		}
		select {
		case <-timer.C:
			return
		case r := <-u.inbox:
			u.take(r)
		}
	}
}

// take processes one queued message for Hangup, answering a BYE or CANCEL with 200.
func (u *UA) take(r Incoming) {
	if !u.accept(r) {
		return
	}
	u.taken(Received, r)
	if method := r.Msg.Method(); method == "BYE" || method == "CANCEL" {
		u.sendBuilt(sip.NewResponse(r.Msg, 200, "", u.tag), r.Src)
	}
}

// end sends what the call needs next to be over (see Hangup). What it
// sends is tracked like any message the UA sends, so a second call of end
// does not send it again. A BYE or CANCEL the script took but did not
// answer gets its 200 first.
func (u *UA) end(c *call) {
	if c.unanswered != nil {
		u.sendBuilt(sip.NewResponse(c.unanswered, 200, "", u.tag), c.from)
	}
	if !c.up() || c.bye != 0 {
		return
	}
	switch {
	case c.final == nil && c.uac:
		if !c.canceled {
			u.sendBuilt(sip.NewCancel(c.invite), c.peer)
		}
	case c.final == nil:
		u.sendBuilt(sip.NewResponse(c.invite, 487, "", u.tag), c.peer)
	default:
		if c.uac && !c.acked {
			u.sendBuilt(sip.NewAck(c.invite, c.final, sip.NewBranch()), c.peer)
		}
		if is2xx(c.final) {
			via := fmt.Sprintf("SIP/2.0/UDP %s;branch=%s", u.local, sip.NewBranch())
			u.sendBuilt(sip.NewBye(c.invite, c.final, c.uac, via, c.cseq+1), c.peer)
		}
	}
}

// sendBuilt sends a message without a body. A send that fails leaves the
// call as it is: Hangup has nothing better to do.
func (u *UA) sendBuilt(m *sip.Message, dst netip.AddrPort) {
	m.UpdateContentLength()
	_, _ = u.Send(m.Bytes(), m, dst)
}
