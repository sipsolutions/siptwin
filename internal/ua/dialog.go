package ua

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/sipsolutions/siptwin/internal/sip"
)

// dialog identifies a dialog by its Call-ID and both tags (RFC 3261 section 12).
type dialog struct {
	callID, local, remote string
}

// dialogOf returns the dialog of a message the UA sent or received. The
// UA's tag is in From when the UA is the client: when it sends a request
// or receives a response.
func dialogOf(m *sip.Message, sent bool) dialog {
	if m.IsRequest() == sent {
		return dialog{m.CallID(), m.FromTag(), m.ToTag()}
	}
	return dialog{m.CallID(), m.ToTag(), m.FromTag()}
}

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
	if method == "PRACK" {
		return u.prack(c, m)
	}
	d, err := c.confirmed(m)
	if err != nil {
		return nil, err
	}
	if d.ended {
		return nil, fmt.Errorf("the dialog of %s has ended", m.Summary())
	}
	return u.inDialog(method, c, d), nil
}

// inDialog builds requests for both the script and cleanup.
func (u *UA) inDialog(method string, c *call, d *callDialog) *sip.Message {
	req := sip.NewInDialog(method, c.invite, d.answer, c.uac, d.target, u.Via(), d.cseq+1)
	if method == "INVITE" {
		req.Add("Contact", u.contact(d.contact))
	}
	return req
}

// Via returns the top Via for a new transaction.
func (u *UA) Via() string {
	return fmt.Sprintf("SIP/2.0/%s %s;branch=%s", strings.ToUpper(u.opts.Transport), u.local, sip.NewBranch())
}

// ContactURI returns the URI of the UA's address, for user unless empty.
func (u *UA) ContactURI(user string) string {
	if user != "" {
		user += "@"
	}
	uri := fmt.Sprintf("sip:%s%s", user, u.local)
	if u.opts.Transport != UDP {
		uri += ";transport=" + u.opts.Transport
	}
	return uri
}

// contact uses the UA's advertised address when the dialog has no Contact.
func (u *UA) contact(value string) string {
	if value != "" {
		return value
	}
	return "<" + u.ContactURI("") + ">"
}

// Ack uses the original dialog routes for a successful re-INVITE.
func (u *UA) Ack(invite, resp *sip.Message) *sip.Message {
	var routes []string
	if is2xx(resp) && invite.ToTag() != "" {
		routes = u.dialogRoutes(invite)
	}
	return sip.NewAck(invite, resp, sip.NewBranch(), routes)
}

// dialogRoutes reads the Record-Route from the peer's initial INVITE or 2xx.
func (u *UA) dialogRoutes(invite *sip.Message) []string {
	c := u.callOf(invite.CallID())
	if c == nil {
		return nil
	}
	d := c.dialog(dialogOf(invite, true))
	if d == nil || d.answer == nil {
		return nil
	}
	if c.uac {
		return d.answer.RouteSet()
	}
	return c.invite.RouteSet()
}

// confirmed returns the dialog of m that a 2xx set up.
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
	if found == nil || found.answer == nil {
		return nil, fmt.Errorf("%s is not in a dialog a 2xx set up", m.Summary())
	}
	return found, nil
}

// prack uses the provisional response's route set for an early dialog.
// A re-INVITE in either direction keeps the established dialog's route set.
func (u *UA) prack(c *call, resp *sip.Message) (*sip.Message, error) {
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
		target = cmp.Or(target, d.target)
	}
	req := sip.NewInDialog("PRACK", c.invite, answer, c.uac, target, u.Via(), d.cseq+1)
	req.Add("RAck", fmt.Sprintf("%d %d INVITE", rseq, tx.CSeq))
	return req, nil
}
