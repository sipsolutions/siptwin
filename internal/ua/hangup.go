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
// copies of the messages it needs, because the script may edit the
// messages it holds.
type call struct {
	invite   *sip.Message   // the initial INVITE
	uac      bool           // the UA sent the INVITE
	peer     netip.AddrPort // where the INVITE went, or came from
	got1xx   bool           // the UA may now send a CANCEL
	canceled bool           // the UA sent a CANCEL
	cancel   *sip.Message   // a CANCEL the UA still has to answer
	final    bool           // the initial INVITE got a final response
	ack      *sip.Message   // ACK still due for a non-2xx final
	dialogs  []*callDialog
}

// A forked INVITE can establish several dialogs. Each has its own route
// set, local sequence number and outstanding requests.
type callDialog struct {
	id          dialog
	answer      *sip.Message // the initial 2xx, nil in an early dialog
	cseq        int          // highest local CSeq, including early requests such as PRACK
	reinvite    *sip.Message // the UA's re-INVITE awaiting a final response
	ack         *sip.Message // ACK still due for a 2xx
	bye         *sip.TxKey   // the UA's BYE, if sent
	incomingBye *sip.Message // a BYE the UA still has to answer
	ended       bool         // either BYE got a final response
}

// up reports whether the call needs cleanup. An outgoing INVITE with no
// response needs neither a CANCEL nor a wait for a final response.
func (c *call) up() bool {
	if c.cancel != nil || c.ack != nil {
		return true
	}
	if !c.final && (!c.uac || c.got1xx) {
		return true
	}
	for _, d := range c.dialogs {
		if d.incomingBye != nil || d.ack != nil || (d.answer != nil && !d.ended) {
			return true
		}
	}
	return false
}

func is2xx(m *sip.Message) bool {
	return m.StatusCode() >= 200 && m.StatusCode() < 300
}

// track updates the UA's calls with a message it sent or the script took.
func (u *UA) track(m *sip.Message, sent bool, peer netip.AddrPort) {
	if m.Method() == "INVITE" && m.ToTag() == "" {
		u.calls = append(u.calls, &call{invite: m.Clone(), uac: sent, peer: peer})
		return
	}
	c := u.callOf(m.CallID())
	if c == nil {
		return
	}
	id := dialogOf(m, sent)
	if m.IsRequest() {
		c.request(m, sent, c.dialog(id))
		return
	}
	tx := m.TxKey()
	if sent != c.uac && tx == c.invite.TxKey() && m.FromTag() == c.invite.FromTag() {
		c.inviteResponse(m, id)
		return
	}
	if m.StatusCode() < 200 {
		return
	}
	if sent && c.cancel != nil && tx == c.cancel.TxKey() {
		c.cancel = nil
		return
	}
	if d := c.dialog(id); d != nil {
		d.response(m, sent, tx)
	}
}

// request follows a request after the initial INVITE.
func (c *call) request(m *sip.Message, sent bool, d *callDialog) {
	tx := m.TxKey()
	if sent && d != nil {
		d.cseq = max(d.cseq, tx.CSeq)
	}
	switch m.Method() {
	case "CANCEL":
		if sent {
			c.canceled = true
		} else {
			c.cancel = m.Clone()
		}
	case "ACK":
		if sent && c.ack != nil && ackKeyFor(m) == ackKeyFor(c.ack) {
			c.ack = nil
		}
		if sent && d != nil && d.ack != nil && tx.CSeq == d.ack.TxKey().CSeq {
			d.ack = nil
		}
	case "INVITE":
		if sent && d != nil {
			d.reinvite = m.Clone()
		}
	case "BYE":
		if d == nil {
			return
		}
		if sent {
			d.bye = &tx
		} else {
			d.incomingBye = m.Clone()
		}
	}
}

// inviteResponse follows the initial INVITE. A tagged provisional response
// can start a dialog, but only a 2xx makes it need a BYE.
func (c *call) inviteResponse(m *sip.Message, id dialog) {
	code := m.StatusCode()
	if code < 200 {
		c.got1xx = true
	} else {
		if code >= 300 && c.uac && !c.final {
			c.ack = sip.NewAck(c.invite, m, "")
		}
		c.final = true
	}
	if !sip.EstablishesDialog(c.invite, code) || (code < 200 && m.ToTag() == "") {
		return
	}
	d := c.dialog(id)
	if d == nil {
		d = &callDialog{id: id}
		if c.uac {
			d.cseq, _ = c.invite.CSeq()
		}
		c.dialogs = append(c.dialogs, d)
	}
	if is2xx(m) && d.answer == nil {
		d.answer = m.Clone()
		if c.uac {
			d.ack = sip.NewAck(c.invite, m, sip.NewBranch())
		}
	}
}

// response matches a final response to a BYE or an outgoing re-INVITE.
func (d *callDialog) response(m *sip.Message, sent bool, tx sip.TxKey) {
	switch {
	case sent && d.incomingBye != nil && tx == d.incomingBye.TxKey():
		d.incomingBye = nil
		d.ended = true
	case !sent && d.bye != nil && tx == *d.bye:
		d.ended = true
	case !sent && d.reinvite != nil && tx == d.reinvite.TxKey():
		if is2xx(m) {
			d.ack = sip.NewAck(d.reinvite, m, sip.NewBranch())
		}
		d.reinvite = nil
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

// dialog finds a branch by both tags, or returns nil.
func (c *call) dialog(id dialog) *callDialog {
	for _, d := range c.dialogs {
		if d.id == id {
			return d
		}
	}
	return nil
}

// HasTrackedCalls reports whether a call the script saw needs cleanup.
func (u *UA) HasTrackedCalls() bool {
	return slices.ContainsFunc(u.calls, (*call).up)
}

// CallsUp also counts queued messages. They may answer a call or start
// one, such as an INVITE the script never took.
func (u *UA) CallsUp() bool {
	return len(u.inbox) > 0 || u.HasTrackedCalls()
}

// Hangup ends the calls the UA left up, when a test file failed. In each
// call it sends, once:
//   - a 200 to a BYE or CANCEL of the SUT the script took but did not
//     answer;
//   - a CANCEL after a provisional response to the UA's pending INVITE;
//   - a 487 while an INVITE the UA received rings;
//   - the ACK of a final response to the UA's INVITE, or of a 2xx to its
//     re-INVITE, it did not acknowledge;
//   - a BYE in each dialog the INVITE set up, to the SUT's latest Contact.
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
	if c.cancel != nil {
		u.sendBuilt(sip.NewResponse(c.cancel, 200, "", u.tag), u.requestSrc[c.cancel.TxKey()])
	}
	switch {
	case !c.final && c.uac && c.got1xx && !c.canceled:
		u.sendBuilt(sip.NewCancel(c.invite), c.peer)
	case !c.final && !c.uac:
		u.sendBuilt(sip.NewResponse(c.invite, 487, "", u.tag), c.peer)
	case c.ack != nil:
		u.sendBuilt(c.ack, c.peer)
	}
	for _, d := range c.dialogs {
		if req := d.incomingBye; req != nil {
			u.sendBuilt(sip.NewResponse(req, 200, "", u.tag), u.requestSrc[req.TxKey()])
		}
		if d.ack != nil {
			u.sendBuilt(d.ack, c.peer)
		}
		if d.answer != nil && !d.ended && d.bye == nil {
			state, _ := u.dialogs.active(d.id)
			via := fmt.Sprintf("SIP/2.0/UDP %s;branch=%s", u.local, sip.NewBranch())
			u.sendBuilt(sip.NewInDialog("BYE", c.invite, d.answer, c.uac, state.target, via, d.cseq+1), c.peer)
		}
	}
}

// sendBuilt sends a message without a body. A send that fails leaves the
// call as it is: Hangup has nothing better to do.
func (u *UA) sendBuilt(m *sip.Message, dst netip.AddrPort) {
	m.UpdateContentLength()
	_, _ = u.Send(m.Bytes(), m, dst)
}
