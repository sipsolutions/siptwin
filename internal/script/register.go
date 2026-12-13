package script

import (
	"fmt"
	"strconv"
	"time"

	lua "github.com/yuin/gopher-lua"

	"siptwin/internal/agent"
	"siptwin/internal/sip"
)

// registration is what an agent's REGISTERs share, so that a refresh or
// an unregister (expires = 0) continues the registration (RFC 3261
// section 10.2): the same Call-ID and From tag, and the next CSeq.
type registration struct {
	callID, tag string
	cseq        int
}

// a:register{ user, password?, domain?, expires?, timeout?, to?, headers?,
// remove? } -> the 200 OK
//
// It sends a REGISTER and waits for the 200. When the registrar answers
// with a 401 or 407, it sends the REGISTER again with digest credentials.
func (e *Env) agentRegister(L *lua.LState) int {
	a := checkAgent(L, 1)
	opts := L.CheckTable(2)
	user := lua.LVAsString(opts.RawGetString("user"))
	if user == "" {
		L.ArgError(2, "register{} needs a user")
	}
	dst := e.destination(L, a, nil, lua.LVAsString(opts.RawGetString("to")))
	domain := lua.LVAsString(opts.RawGetString("domain"))
	if domain == "" {
		domain = dst.Addr().String()
	}
	expires := 3600
	if v, ok := opts.RawGetString("expires").(lua.LNumber); ok {
		expires = int(v)
	}
	spec := agent.Spec{Method: "REGISTER", Status: 200, Skip: []string{"100"}, Timeout: 5 * time.Second}
	if ms, ok := opts.RawGetString("timeout").(lua.LNumber); ok {
		spec.Timeout = time.Duration(float64(ms) * float64(time.Millisecond))
	}
	if a.reg.callID == "" {
		a.reg.callID, a.reg.tag = a.sip.NewID(), a.sip.NewID()
	}

	send := func(challenge *sip.Message) {
		a.reg.cseq++
		m := registerRequest(a, user, domain, expires)
		applyOptions(L, e.newRenderer(L, a, nil), m, opts)
		if challenge != nil {
			password, ok := opts.RawGetString("password").(lua.LString)
			if !ok {
				L.RaiseError("register: %s asks for credentials, and register{} has no password", challenge.Summary())
			}
			if err := sip.Authorize(m, challenge, user, string(password)); err != nil {
				L.RaiseError("register: %v", err)
			}
		}
		if err := a.sip.Send(m.Bytes(), m, dst); err != nil {
			L.RaiseError("%v", err)
		}
	}

	send(nil)
	in, err := a.sip.Expect(e.ctx, spec)
	if err != nil && isChallenge(in.Msg) {
		send(in.Msg)
		in, err = a.sip.Expect(e.ctx, spec)
		if err != nil && isChallenge(in.Msg) {
			e.failNow(L, fmt.Sprintf("register: %s refused the credentials of %s", in.Msg.Summary(), user))
		}
	}
	if err != nil {
		if e.ctx.Err() != nil {
			interrupted(L)
		}
		e.failNow(L, "register: "+err.Error())
	}
	L.Push(newMessage(L, in.Msg, in.Src))
	return 1
}

// isChallenge reports whether m is a 401 or 407 to a REGISTER. m is nil
// when Expect failed without a message.
func isChallenge(m *sip.Message) bool {
	if m == nil {
		return false
	}
	_, method := m.CSeq()
	return method == "REGISTER" && (m.StatusCode() == 401 || m.StatusCode() == 407)
}

// registerRequest builds the agent's next REGISTER for user@domain, with
// its Contact on the agent's address.
func registerRequest(a *agentObj, user, domain string, expires int) *sip.Message {
	local := a.sip.LocalAddr()
	m := &sip.Message{StartLine: "REGISTER sip:" + domain + " SIP/2.0"}
	m.Add("Via", fmt.Sprintf("SIP/2.0/UDP %s;branch=%s", local, a.sip.NewBranch()))
	m.Add("Max-Forwards", "70")
	m.Add("From", fmt.Sprintf("<sip:%s@%s>;tag=%s", user, domain, a.reg.tag))
	m.Add("To", fmt.Sprintf("<sip:%s@%s>", user, domain))
	m.Add("Call-ID", a.reg.callID)
	m.Add("CSeq", strconv.Itoa(a.reg.cseq)+" REGISTER")
	m.Add("Contact", fmt.Sprintf("<sip:%s@%s>", user, local))
	m.Add("Expires", strconv.Itoa(expires))
	return m
}
