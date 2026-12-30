package script

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	lua "github.com/yuin/gopher-lua"

	"github.com/sipsolutions/siptwin/internal/sip"
	"github.com/sipsolutions/siptwin/internal/ua"
)

// a:send(template_or_message [, vars [, opts]]) -> the sent message
func (e *Env) uaSend(L *lua.LState) int {
	a := checkUA(L, 1)
	opts := L.OptTable(4, L.NewTable())
	checkOptions(L, opts, "send", "raw", "to")
	raw := boolOption(L, opts, "raw", false)
	to := stringOption(L, opts, "to")

	var data []byte
	var m *sip.Message
	if _, isMessage := L.Get(2).(*lua.LUserData); isMessage {
		if L.Get(3) != lua.LNil {
			L.ArgError(3, "a message takes no template variables, use send(m, nil, opts)")
		}
		m = checkMessage(L, 2).msg.Clone()
		if !raw {
			m.UpdateContentLength()
		}
		data = m.Bytes()
	} else {
		r := e.newRenderer(L, a, L.OptTable(3, nil))
		tpl := L.CheckString(2)
		if raw {
			data = []byte(r.expand(tpl))
			m, _ = sip.ParseText(data) // only for logs; nil when not valid SIP
		} else {
			m = r.message(tpl)
			data = m.Bytes()
		}
	}

	dst := a.destination(L, m, to)
	return e.send(L, a, data, m, dst)
}

// send returns the sent message to Lua, or no values for raw data that is
// not SIP.
func (e *Env) send(L *lua.LState, a *uaObj, data []byte, m *sip.Message, dst netip.AddrPort) int {
	at, err := a.sip.Send(e.ctx, data, m, dst)
	if err != nil {
		e.sendFailed(L, a, err)
	}
	if m == nil {
		return 0
	}
	return pushMessage(L, &messageObj{msg: m, at: at})
}

// sendFailed ends the file. Over TCP and TLS the SUT refused or broke the
// connection, which is a failure of the test.
func (e *Env) sendFailed(L *lua.LState, a *uaObj, err error) {
	if a.sip.Transport() != ua.UDP {
		e.expectFailed(L, err.Error())
	}
	L.RaiseError("%v", err)
}

// destination picks where a send goes: opts.to, else the UA's rule
// (requests to the remote, responses to the request's source).
func (a *uaObj) destination(L *lua.LState, m *sip.Message, to string) netip.AddrPort {
	if to != "" {
		dst, err := ua.ParseAddrPort(to, a.sip.Transport())
		if err != nil {
			L.RaiseError("to = %q is not ip:port", to)
		}
		return dst
	}
	dst, err := a.sip.Destination(m)
	if err != nil {
		L.RaiseError("%v", err)
	}
	return dst
}

// a:render(template [, vars]) -> an editable message
func (e *Env) uaRender(L *lua.LState) int {
	a := checkUA(L, 1)
	r := e.newRenderer(L, a, L.OptTable(3, nil))
	return pushMessage(L, &messageObj{msg: r.message(L.CheckString(2))})
}

// a:reply(req, code [, opts]) -> the sent response
func (e *Env) uaReply(L *lua.LState) int {
	a := checkUA(L, 1)
	req := checkMessage(L, 2)
	code := L.CheckInt(3)
	opts := L.OptTable(4, L.NewTable())
	checkOptions(L, opts, "reply", "reason", "headers", "remove", "sdp", "body", "content_type")
	r := e.newRenderer(L, a, nil)

	reason := stringOption(L, opts, "reason")
	resp := sip.NewReply(req.msg, code, reason, a.sip.Tag(), a.sip.ContactURI(""))
	applyOptions(L, r, resp, opts)
	return e.sendReply(L, a, req, resp)
}

// a:challenge(req [, {code, realm, algorithm}]) -> the sent 401 or 407
//
// The default code is 401 for a REGISTER, as a registrar answers, and 407
// for any other request, as a proxy does (RFC 3261 section 22.1).
func (e *Env) uaChallenge(L *lua.LState) int {
	a := checkUA(L, 1)
	req := checkMessage(L, 2)
	switch method := req.msg.Method(); {
	case !req.msg.IsRequest():
		L.ArgError(2, "challenge: want a request, got "+req.msg.Summary())
	case method == "ACK" || method == "CANCEL":
		L.ArgError(2, "challenge: ACK and CANCEL are never challenged (RFC 3261 section 22.1), got "+req.msg.Summary())
	}
	opts := L.OptTable(3, L.NewTable())
	checkOptions(L, opts, "challenge", "code", "realm", "algorithm")
	code := 407
	if req.msg.Method() == "REGISTER" {
		code = 401
	}
	realm, ok := lookupStringOption(L, opts, "realm")
	if !ok {
		realm = sip.URIHost(req.msg.RequestURI())
	}
	algorithm := stringOption(L, opts, "algorithm")
	if algorithm == "" {
		algorithm = "MD5"
	}
	resp := sip.NewResponse(req.msg, intOption(L, opts, "code", code), "", a.sip.Tag())
	if err := sip.Challenge(resp, realm, algorithm); err != nil {
		L.RaiseError("%v", err)
	}
	resp.UpdateContentLength()
	return e.sendReply(L, a, req, resp)
}

// sendReply sends resp, the answer to req, where req came from.
func (e *Env) sendReply(L *lua.LState, a *uaObj, req *messageObj, resp *sip.Message) int {
	dst := req.src
	if !dst.IsValid() { // a request built by the script itself
		dst = a.destination(L, resp, "")
	}
	return e.send(L, a, resp.Bytes(), resp, dst)
}

// a:cancel(invite [, opts]) -> the sent CANCEL
func (e *Env) uaCancel(L *lua.LState) int {
	a := checkUA(L, 1)
	opts := requestOptions(L, 3, "cancel")
	invite := checkInvite(L, 2, "cancel")
	return e.sendBuilt(L, a, sip.NewCancel(invite), opts)
}

// a:ack(invite, response [, opts]) -> the sent ACK
func (e *Env) uaAck(L *lua.LState) int {
	a := checkUA(L, 1)
	opts := requestOptions(L, 4, "ack")
	invite := checkInvite(L, 2, "ack")
	resp := checkMessage(L, 3).msg
	n, method := resp.CSeq()
	inviteN, _ := invite.CSeq()
	if resp.IsRequest() || resp.StatusCode() < 200 || method != "INVITE" {
		L.ArgError(3, "ack: want a final response to the INVITE, got "+resp.Summary())
	}
	if n != inviteN || resp.CallID() != invite.CallID() {
		L.ArgError(3, fmt.Sprintf("ack: %s (CSeq %d) does not answer this INVITE (CSeq %d)", resp.Summary(), n, inviteN))
	}
	return e.sendBuilt(L, a, a.sip.Ack(invite, resp), opts)
}

// dialogRequest returns a:bye(m [, opts]), a:reinvite(m [, opts]) or
// a:prack(resp [, opts]): each sends a request of method in the dialog of
// a message the UA sent or took (see ua.UA.DialogRequest), with the
// options of cancel and ack, and returns it.
func (e *Env) dialogRequest(method, fn string) lua.LGFunction {
	return func(L *lua.LState) int {
		a := checkUA(L, 1)
		m := checkMessage(L, 2).msg
		opts := requestOptions(L, 3, fn)
		req, err := a.sip.DialogRequest(method, m)
		if err != nil {
			L.RaiseError("%s: %v", fn, err)
		}
		return e.sendBuilt(L, a, req, opts)
	}
}

// checkInvite returns argument n, which must be an INVITE.
func checkInvite(L *lua.LState, n int, fn string) *sip.Message {
	m := checkMessage(L, n).msg
	if m.Method() != "INVITE" {
		L.ArgError(n, fn+": want the INVITE, got "+m.Summary())
	}
	return m
}

// requestOptions reads the options shared by the request builders.
func requestOptions(L *lua.LState, n int, fn string) *lua.LTable {
	opts := L.OptTable(n, L.NewTable())
	checkOptions(L, opts, fn, "to", "headers", "remove", "sdp", "body", "content_type")
	return opts
}

// sendBuilt applies opts to a request built by siptwin and sends it, as
// send does: to opts.to, else to the remote.
func (e *Env) sendBuilt(L *lua.LState, a *uaObj, m *sip.Message, opts *lua.LTable) int {
	applyOptions(L, e.newRenderer(L, a, nil), m, opts)
	dst := a.destination(L, m, stringOption(L, opts, "to"))
	return e.send(L, a, m.Bytes(), m, dst)
}

// applyOptions applies the options of reply, cancel, ack, bye, reinvite,
// prack and register to a message siptwin built: headers, remove, then
// the body (sdp, or body with content_type). It sets Content-Length.
func applyOptions(L *lua.LState, r *renderer, m *sip.Message, opts *lua.LTable) {
	body, hasBody := lookupStringOption(L, opts, "body")
	if hasBody && opts.RawGetString("sdp") != lua.LNil {
		L.RaiseError("use either sdp or body")
	}
	if !hasBody && opts.RawGetString("content_type") != lua.LNil {
		L.RaiseError("content_type requires body")
	}
	applyHeaders(L, r, m, opts.RawGetString("headers"))
	if remove := tableOption(L, opts, "remove"); remove != nil {
		remove.ForEach(func(_, name lua.LValue) {
			if name.Type() != lua.LTString {
				L.RaiseError("remove entries must be header names, got %s", name.Type())
			}
			m.Remove(name.String())
		})
	}
	switch desc := opts.RawGetString("sdp").(type) {
	case *lua.LNilType:
	case lua.LString:
		setSDP(m, withCRLF(r.expand(string(desc))))
	case *lua.LUserData:
		setSDP(m, checkSDPValue(L, desc).String())
	default:
		L.RaiseError("sdp must be a string or an SDP object, got %s", desc.Type())
	}
	if hasBody {
		m.Body = []byte(r.expand(body))
		if ct := stringOption(L, opts, "content_type"); ct != "" {
			m.Set("Content-Type", ct)
		}
	}
	m.UpdateContentLength()
}

// applyHeaders applies the headers option: a string of header lines
// (rendered as a template, order kept) or a table {name = value} (applied
// in name order). Each header replaces the headers of the same name.
func applyHeaders(L *lua.LState, r *renderer, m *sip.Message, v lua.LValue) {
	switch headers := v.(type) {
	case *lua.LNilType:
		return
	case lua.LString:
		replaced := map[string]bool{}
		for line := range strings.SplitSeq(r.expand(string(headers)), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			name, value, ok := strings.Cut(line, ":")
			if !ok {
				L.RaiseError("headers: line %q has no colon", line)
			}
			if canon := sip.CanonicalName(name); !replaced[canon] {
				m.Remove(name)
				replaced[canon] = true
			}
			m.Add(strings.TrimSpace(name), strings.TrimSpace(value))
		}
	case *lua.LTable:
		var names []string
		headers.ForEach(func(k, _ lua.LValue) {
			if k.Type() != lua.LTString {
				L.RaiseError("headers must have string keys, got %s", k.Type())
			}
			names = append(names, k.String())
		})
		slices.Sort(names)
		for _, name := range names {
			m.Set(name, L.ToStringMeta(headers.RawGetString(name)).String())
		}
	default:
		L.RaiseError("headers must be a string or table, got %s", v.Type())
	}
}
