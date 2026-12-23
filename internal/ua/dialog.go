package ua

import (
	"fmt"

	"siptwin/internal/sip"
)

// DialogRequest builds a request of method in the dialog of m, for the
// script to send: a BYE or a re-INVITE in a dialog a 2xx set up, or a
// PRACK of the reliable provisional response m (RFC 3262 section 7.2).
//
// m is a message of the dialog that the UA sent or the script took, such
// as the 2xx; the INVITE itself names the dialog when only one 2xx
// answered it. The request goes to the SUT's latest Contact through the
// dialog's route set, with the CSeq number after the UA's highest one in
// the dialog. A re-INVITE carries the UA's Contact of the dialog.
func (u *UA) DialogRequest(method string, m *sip.Message) (*sip.Message, error) {
	c := u.callOf(m.CallID())
	if c == nil {
		return nil, fmt.Errorf("%s is not in a call of UA %s", m.Summary(), u.opts.Name)
	}
	via := fmt.Sprintf("SIP/2.0/UDP %s;branch=%s", u.local, sip.NewBranch())
	if method == "PRACK" {
		return u.prack(c, m, via)
	}
	d, err := c.confirmed(m)
	if err != nil {
		return nil, err
	}
	state, _ := u.dialogs.active(d.id)
	target := state.target
	if target == "" && c.uac {
		target = d.answer.ContactURI()
	} else if target == "" {
		target = c.invite.ContactURI()
	}
	req := sip.NewInDialog(method, c.invite, d.answer, c.uac, target, via, d.cseq+1)
	if method == "INVITE" {
		contact := state.contact
		if contact == "" {
			contact = fmt.Sprintf("<sip:%s>", u.local)
		}
		req.Add("Contact", contact)
	}
	return req, nil
}

// confirmed returns the dialog of m that a 2xx set up and no BYE ended.
func (c *call) confirmed(m *sip.Message) (*callDialog, error) {
	var found *callDialog
	if m.ToTag() != "" {
		found = c.dialog(dialogOf(m, true))
		if found == nil {
			found = c.dialog(dialogOf(m, false))
		}
	} else if m.Method() == "INVITE" && m.TxKey() == c.invite.TxKey() && m.FromTag() == c.invite.FromTag() {
		count := 0
		for _, d := range c.dialogs {
			if d.answer != nil {
				found = d
				count++
			}
		}
		if count > 1 {
			return nil, fmt.Errorf("%s set up %d dialogs", m.Summary(), count)
		}
	}
	switch {
	case found == nil || found.answer == nil:
		return nil, fmt.Errorf("%s is not in a dialog a 2xx set up", m.Summary())
	case found.ended:
		return nil, fmt.Errorf("the dialog of %s has ended", m.Summary())
	}
	return found, nil
}

// prack uses the provisional response's route set for an early dialog.
// A re-INVITE in either direction keeps the established dialog's route set.
func (u *UA) prack(c *call, resp *sip.Message, via string) (*sip.Message, error) {
	tx := resp.TxKey()
	if code := resp.StatusCode(); code <= 100 || code >= 200 || tx.Method != "INVITE" {
		return nil, fmt.Errorf("want a provisional response to an INVITE, got %s", resp.Summary())
	}
	rseq := resp.ReliableRSeq()
	if rseq == 0 {
		return nil, fmt.Errorf("%s is not reliable: it needs a valid RSeq and Require: 100rel", resp.Summary())
	}
	initial := tx == c.invite.TxKey() && resp.FromTag() == c.invite.FromTag()
	if initial && !c.uac {
		return nil, fmt.Errorf("%s answers an INVITE UA %s received", resp.Summary(), u.opts.Name)
	}
	d := c.dialog(dialogOf(resp, false))
	if d == nil || resp.ToTag() == "" {
		return nil, fmt.Errorf("%s is not in a dialog of UA %s", resp.Summary(), u.opts.Name)
	}
	if d.ended {
		return nil, fmt.Errorf("the dialog of %s has ended", resp.Summary())
	}
	answer, target := resp, resp.ContactURI()
	if !initial {
		if d.reinvite == nil || tx != d.reinvite.TxKey() || d.answer == nil {
			return nil, fmt.Errorf("%s does not answer an INVITE UA %s sent", resp.Summary(), u.opts.Name)
		}
		answer = d.answer
		if target == "" {
			state, _ := u.dialogs.active(d.id)
			target = state.target
		}
	}
	req := sip.NewInDialog("PRACK", c.invite, answer, c.uac, target, via, d.cseq+1)
	req.Add("RAck", fmt.Sprintf("%d %d INVITE", rseq, tx.CSeq))
	return req, nil
}
