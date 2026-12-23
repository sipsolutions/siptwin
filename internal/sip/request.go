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
//     the dialog. It goes to resp's Contact through the dialog's route set,
//     taken from the initial 2xx or kept from the re-INVITE. Its Via has
//     the branch newBranch, and it keeps the INVITE's credentials.
//   - For any other final response (section 17.1.1.3), the ACK is part of
//     the INVITE transaction: the INVITE's Request-URI, top Via and Route.
//
// The ACK has no body and no Content-Length; the caller adds them.
func NewAck(invite, resp *Message, newBranch string) *Message {
	n, _ := invite.CSeq()
	is2xx := resp.StatusCode() >= 200 && resp.StatusCode() < 300
	uri, via := invite.RequestURI(), invite.Get("Via")
	contact := resp.ContactURI()
	if is2xx {
		via = WithHeaderParam(via, "branch", newBranch)
		if contact != "" && invite.strictTarget == "" {
			uri = contact
		}
	}
	var m *Message
	if is2xx && invite.ToTag() == "" {
		m = routedRequest("ACK", uri, via, resp.RouteSet())
	} else {
		m = routedRequest("ACK", uri, via, nil)
		copyHeaders(m, invite, "route")
		if is2xx && invite.strictTarget != "" && contact != "" {
			last := &m.Headers[len(m.Headers)-1]
			if last.Name == "Route" && last.Value == invite.strictTarget {
				*last = Header{Name: "Route", Value: "<" + contact + ">"}
			}
		}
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

// NewInDialog builds a request of method, such as BYE, INVITE or PRACK,
// in the dialog that invite and answer set up (RFC 3261 section 12.2.1.1):
// answer is the 2xx, or for PRACK the reliable provisional response. The
// request is from the UAC when uac is true, else from the UAS. It goes to
// target, the other side's Contact URI (or its URI when target is empty),
// through the route set, with the top Via via and the CSeq number n.
//
// The request has no Contact and no Content-Length; the caller adds them.
func NewInDialog(method string, invite, answer *Message, uac bool, target, via string, n int) *Message {
	var local, remote string
	var routes []string
	if uac {
		local, remote, routes = invite.Get("From"), answer.Get("To"), answer.RouteSet()
	} else {
		local, remote, routes = answer.Get("To"), invite.Get("From"), invite.RouteSet()
	}
	if target == "" {
		target = AddrURI(remote)
	}
	m := routedRequest(method, target, via, routes)
	m.Add("From", local)
	m.Add("To", remote)
	m.Add("Call-ID", invite.CallID())
	m.Add("CSeq", fmt.Sprintf("%d %s", n, method))
	return m
}

// routedRequest applies RFC 3261 section 12.2.1.1. A strict first proxy
// takes the Request-URI and the remote target becomes the last Route.
func routedRequest(method, target, via string, routes []string) *Message {
	m := &Message{}
	if len(routes) > 0 {
		if _, loose := URIParam(routes[0], "lr"); !loose {
			m.strictTarget = "<" + target + ">"
			target = strictURI(routes[0])
			routes = append(routes[1:], m.strictTarget)
		}
	}
	m.StartLine = method + " " + target + " SIP/2.0"
	m.Add("Via", via)
	m.Add("Max-Forwards", maxForwards)
	for _, route := range routes {
		m.Add("Route", route)
	}
	return m
}

// strictURI drops URI headers and the method parameter, which are not
// allowed in a Request-URI (RFC 3261 section 19.1.1).
func strictURI(route string) string {
	uri := AddrURI(route)
	start := strings.LastIndexByte(uri, '@') + 1
	host, _, _ := strings.Cut(uri[start:], "?")
	parts := strings.Split(host, ";")
	keep := parts[:1]
	for _, param := range parts[1:] {
		name, _, _ := strings.Cut(param, "=")
		if !strings.EqualFold(name, "method") {
			keep = append(keep, param)
		}
	}
	return uri[:start] + strings.Join(keep, ";")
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
