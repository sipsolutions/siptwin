package script

import (
	"fmt"
	"strconv"

	lua "github.com/yuin/gopher-lua"

	"siptwin/internal/sip"
	"siptwin/internal/ua"
)

// registration is what a UA's REGISTERs share, so that a refresh or
// an unregister (expires = 0) continues the registration (RFC 3261
// section 10.2): the same Call-ID and From tag, and the next CSeq.
type registration struct {
	callID, tag string
	cseq        int
}

// a:register{ user, password?, domain?, expires?, timeout?, to?, headers?,
// remove?, sdp?, body?, content_type? } -> the 200 OK
//
// It sends a REGISTER and waits for the 200. When the registrar answers
// with a 401 or 407, it sends the REGISTER again with digest credentials.
// Every REGISTER of the UA has the same Call-ID, so a late response to an
// earlier one is skipped by its CSeq number.
func (e *Env) uaRegister(L *lua.LState) int {
	a := checkUA(L, 1)
	opts := L.CheckTable(2)
	checkOptions(L, opts, "register", "user", "password", "domain", "expires", "timeout", "to",
		"headers", "remove", "sdp", "body", "content_type")
	user := stringOrNumberOption(L, opts, "user")
	if user == "" {
		L.ArgError(2, "register{} needs a user")
	}
	password, hasPassword := lookupStringOption(L, opts, "password")
	dst := a.destination(L, nil, stringOption(L, opts, "to"))
	domain := stringOption(L, opts, "domain")
	if domain == "" {
		domain = dst.Addr().String()
	}
	expires := intOption(L, opts, "expires", 3600)
	spec := ua.Spec{
		Want:    []string{"200", "401", "407"},
		Method:  "REGISTER",
		Skip:    []string{"100"},
		Timeout: milliseconds(numberOption(L, opts, "timeout", 5000)),
	}
	if a.reg.callID == "" {
		a.reg.callID, a.reg.tag = sip.NewID(), sip.NewID()
	}

	attempt := func(challenge *sip.Message) ua.Incoming {
		a.reg.cseq++
		m := registerRequest(a, user, domain, expires)
		applyOptions(L, e.newRenderer(L, a, nil), m, opts)
		if challenge != nil {
			if !hasPassword {
				L.RaiseError("register: %s asks for credentials, and register{} has no password", challenge.Summary())
			}
			if err := sip.Authorize(m, challenge, user, password); err != nil {
				L.RaiseError("register: %v", err)
			}
		}
		if _, err := a.sip.Send(m.Bytes(), m, dst); err != nil {
			L.RaiseError("%v", err)
		}
		tx := m.TxKey()
		spec.Transaction = &tx
		in, err := a.sip.Expect(e.ctx, spec)
		if err != nil {
			e.expectFailed(L, "register: "+err.Error())
		}
		return in
	}

	in := attempt(nil)
	if in.Msg.StatusCode() != 200 {
		in = attempt(in.Msg)
		if in.Msg.StatusCode() != 200 {
			e.failNow(L, fmt.Sprintf("register: %s refused the credentials of %s", in.Msg.Summary(), user))
		}
	}
	return pushReceived(L, in)
}

// registerRequest builds the UA's next REGISTER for user@domain, with
// its Contact on the UA's address.
func registerRequest(a *uaObj, user, domain string, expires int) *sip.Message {
	local := a.sip.LocalAddr()
	m := &sip.Message{StartLine: "REGISTER sip:" + domain + " SIP/2.0"}
	m.Add("Via", fmt.Sprintf("SIP/2.0/UDP %s;branch=%s", local, sip.NewBranch()))
	m.Add("Max-Forwards", "70")
	m.Add("From", fmt.Sprintf("<sip:%s@%s>;tag=%s", user, domain, a.reg.tag))
	m.Add("To", fmt.Sprintf("<sip:%s@%s>", user, domain))
	m.Add("Call-ID", a.reg.callID)
	m.Add("CSeq", strconv.Itoa(a.reg.cseq)+" REGISTER")
	m.Add("Contact", fmt.Sprintf("<sip:%s@%s>", user, local))
	m.Add("Expires", strconv.Itoa(expires))
	return m
}
