package sip

import (
	"fmt"
	"strings"
)

// maxForwards is the Max-Forwards of the requests a UA starts (RFC 3261
// section 8.1.1.6).
const maxForwards = "70"

// NewCancel builds the CANCEL of invite (RFC 3261 section 9.1): the
// INVITE's Request-URI, top Via, Route, From, To and Call-ID, and its CSeq
// number with the method CANCEL.
//
// The CANCEL has no Content-Length; the caller adds it.
func NewCancel(invite *Message) *Message {
	n, _ := invite.CSeq()
	m := &Message{StartLine: "CANCEL " + invite.RequestURI() + " SIP/2.0"}
	m.Add("Via", invite.Get("Via"))
	m.Add("Max-Forwards", maxForwards)
	copyHeaders(m, invite, "route")
	copyHeaders(m, invite, "from")
	copyHeaders(m, invite, "to")
	copyHeaders(m, invite, "call-id")
	m.Add("CSeq", fmt.Sprintf("%d CANCEL", n))
	return m
}

// NewAck builds the ACK of invite for its final response resp. Both kinds
// have the INVITE's From and Call-ID, resp's To, and the INVITE's CSeq
// number with the method ACK.
//
//   - For a 2xx (RFC 3261 section 13.2.2.4), the ACK is a new transaction in
//     the dialog: it goes to resp's Contact through resp's route set (loose
//     routing), its Via has the branch newBranch, and it keeps the INVITE's
//     credentials.
//   - For any other final response (section 17.1.1.3), the ACK is part of
//     the INVITE transaction: the INVITE's Request-URI, top Via and Route.
//
// The ACK has no body and no Content-Length; the caller adds them.
func NewAck(invite, resp *Message, newBranch string) *Message {
	n, _ := invite.CSeq()
	is2xx := resp.StatusCode() >= 200 && resp.StatusCode() < 300
	uri, via := invite.RequestURI(), invite.Get("Via")
	if is2xx {
		if contact := resp.ContactURI(); contact != "" {
			uri = contact
		}
		via = withBranch(via, newBranch)
	}
	m := &Message{StartLine: "ACK " + uri + " SIP/2.0"}
	m.Add("Via", via)
	m.Add("Max-Forwards", maxForwards)
	if is2xx {
		for _, route := range resp.RouteSet() {
			m.Add("Route", route)
		}
	} else {
		copyHeaders(m, invite, "route")
	}
	copyHeaders(m, invite, "from")
	copyHeaders(m, resp, "to")
	copyHeaders(m, invite, "call-id")
	m.Add("CSeq", fmt.Sprintf("%d ACK", n))
	if is2xx {
		copyHeaders(m, invite, "authorization")
		copyHeaders(m, invite, "proxy-authorization")
	}
	return m
}

// NewBye builds a BYE in the call that invite and its 2xx answer set up
// (RFC 3261 sections 12.2.1.1 and 15.1.1): from the UAC when uac is true,
// else from the UAS. It goes to the other side's Contact through the
// route set (or to its URI when it has no Contact), with the top Via via
// and the CSeq number n.
//
// The BYE has no Content-Length; the caller adds it.
func NewBye(invite, answer *Message, uac bool, via string, n int) *Message {
	var local, remote, target string
	var routes []string
	if uac {
		local, remote = invite.Get("From"), answer.Get("To")
		target, routes = answer.ContactURI(), answer.RouteSet()
	} else {
		local, remote = answer.Get("To"), invite.Get("From")
		target, routes = invite.ContactURI(), invite.RouteSet()
	}
	if target == "" {
		target = AddrURI(remote)
	}
	m := &Message{StartLine: "BYE " + target + " SIP/2.0"}
	m.Add("Via", via)
	m.Add("Max-Forwards", maxForwards)
	for _, route := range routes {
		m.Add("Route", route)
	}
	m.Add("From", local)
	m.Add("To", remote)
	m.Add("Call-ID", invite.CallID())
	m.Add("CSeq", fmt.Sprintf("%d BYE", n))
	return m
}

// copyHeaders appends the header lines of src named canon (a canonical
// name), as they are written.
func copyHeaders(dst, src *Message, canon string) {
	for _, h := range src.Headers {
		if CanonicalName(h.Name) == canon {
			dst.Headers = append(dst.Headers, h)
		}
	}
}

// withBranch returns a Via value with its branch parameter set to branch.
func withBranch(via, branch string) string {
	old, ok := HeaderParam(via, "branch")
	if !ok {
		return via + ";branch=" + branch
	}
	return strings.Replace(via, "branch="+old, "branch="+branch, 1)
}
