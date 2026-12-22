package ua

import (
	"fmt"
	"slices"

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
	var found []*callDialog
	for _, d := range c.dialogs {
		if d.answer != nil && d.has(m) {
			found = append(found, d)
		}
	}
	switch {
	case len(found) == 0:
		return nil, fmt.Errorf("%s is not in a dialog a 2xx set up", m.Summary())
	case len(found) > 1:
		return nil, fmt.Errorf("%s set up %d dialogs", m.Summary(), len(found))
	case found[0].ended:
		return nil, fmt.Errorf("the dialog of %s has ended", m.Summary())
	}
	return found[0], nil
}

// has reports whether m is in the dialog: its tags match in either
// direction, or m has no To tag, as the initial INVITE.
func (d *callDialog) has(m *sip.Message) bool {
	from, to := m.FromTag(), m.ToTag()
	return to == "" || (from == d.id.local && to == d.id.remote) || (from == d.id.remote && to == d.id.local)
}

// prack builds the PRACK of resp, a reliable provisional response to the
// UA's INVITE. It goes to resp's Contact through resp's route set, and
// its RAck names resp's RSeq and CSeq.
func (u *UA) prack(c *call, resp *sip.Message, via string) (*sip.Message, error) {
	n, method := resp.CSeq()
	rseq := resp.Get("RSeq")
	switch {
	case resp.IsRequest() || resp.StatusCode() >= 200 || method != "INVITE":
		return nil, fmt.Errorf("want a provisional response to an INVITE, got %s", resp.Summary())
	case rseq == "" || !slices.Contains(resp.OptionTags("Require"), "100rel"):
		return nil, fmt.Errorf("%s is not reliable: it has no RSeq or no Require: 100rel", resp.Summary())
	case !c.uac:
		return nil, fmt.Errorf("%s answers an INVITE UA %s received", resp.Summary(), u.opts.Name)
	}
	d := c.dialog(dialogOf(resp, false))
	if d == nil || resp.ToTag() == "" {
		return nil, fmt.Errorf("%s is not in a dialog of UA %s", resp.Summary(), u.opts.Name)
	}
	req := sip.NewInDialog("PRACK", c.invite, resp, true, resp.ContactURI(), via, d.cseq+1)
	req.Add("RAck", fmt.Sprintf("%s %d %s", rseq, n, method))
	return req, nil
}
