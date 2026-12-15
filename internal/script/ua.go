package script

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	lua "github.com/yuin/gopher-lua"

	"siptwin/internal/rtp"
	"siptwin/internal/sip"
	"siptwin/internal/ua"
)

// uaObj is the Lua object returned by ua{}.
type uaObj struct {
	sip *ua.UA
	rtp *rtp.Session
	reg registration // a:register state (register.go)
}

func (e *Env) openUA(L *lua.LState) {
	methods := map[string]lua.LGFunction{
		"send":        e.uaSend,
		"render":      e.uaRender,
		"reply":       e.uaReply,
		"cancel":      e.uaCancel,
		"ack":         e.uaAck,
		"expect":      e.uaExpect,
		"expect_none": e.uaExpectNone,
		"register":    e.uaRegister,
		"new_call":    uaNewCall,
	}
	mt := L.NewTypeMetatable("ua")
	mt.RawSetString("__index", L.NewFunction(func(L *lua.LState) int {
		a := checkUA(L, 1)
		key := L.CheckString(2)
		if fn, ok := methods[key]; ok {
			L.Push(L.NewFunction(fn))
			return 1
		}
		L.Push(uaField(L, a, key))
		return 1
	}))
	mt.RawSetString("__tostring", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString("ua " + checkUA(L, 1).sip.Name()))
		return 1
	}))

	rtpMethods := map[string]lua.LGFunction{"start": e.rtpStart, "stop": rtpStop, "stats": rtpStats, "dtmf": e.rtpDTMF}
	rtpMT := L.NewTypeMetatable("rtp")
	rtpMT.RawSetString("__index", L.NewFunction(func(L *lua.LState) int {
		checkRTP(L, 1)
		if fn, ok := rtpMethods[L.CheckString(2)]; ok {
			L.Push(L.NewFunction(fn))
			return 1
		}
		return 0
	}))
}

// uaField returns the read-only fields of a UA.
func uaField(L *lua.LState, a *uaObj, key string) lua.LValue {
	local := a.sip.LocalAddr()
	switch key {
	case "name":
		return lua.LString(a.sip.Name())
	case "local_ip":
		return lua.LString(local.Addr().String())
	case "local_port":
		return lua.LNumber(local.Port())
	case "remote_ip", "remote_port":
		remote := a.sip.Remote()
		if !remote.IsValid() {
			return lua.LNil
		}
		if key == "remote_ip" {
			return lua.LString(remote.Addr().String())
		}
		return lua.LNumber(remote.Port())
	case "rtp_port":
		return lua.LNumber(a.rtp.Port())
	case "call_id":
		return lua.LString(a.sip.CallID())
	case "tag":
		return lua.LString(a.sip.Tag())
	case "rtp":
		ud := L.NewUserData()
		ud.Value = a.rtp
		L.SetMetatable(ud, L.GetTypeMetatable("rtp"))
		return ud
	}
	return lua.LNil
}

func checkUA(L *lua.LState, n int) *uaObj {
	if a, ok := L.CheckUserData(n).Value.(*uaObj); ok {
		return a
	}
	L.ArgError(n, "ua expected")
	return nil
}

// ua{ name, bind?, remote?, rtp_port?, auto_options?, auto_retransmit? }
func (e *Env) newUA(L *lua.LState) int {
	opts := L.CheckTable(1)
	name := lua.LVAsString(opts.RawGetString("name"))
	if name == "" {
		L.ArgError(1, "ua{} needs a name")
	}
	a, err := ua.New(ua.Options{
		Name:           name,
		Bind:           lua.LVAsString(opts.RawGetString("bind")),
		Remote:         lua.LVAsString(opts.RawGetString("remote")),
		AutoOptions:    opts.RawGetString("auto_options") != lua.LFalse,
		AutoRetransmit: opts.RawGetString("auto_retransmit") != lua.LFalse,
		OldCallIDs:     e.OldCallIDs,
		NewID:          e.NewID,
		Tap:            e.Tap,
		OnEvent:        e.OnEvent,
	})
	if err != nil {
		L.RaiseError("%v", err)
	}
	session, err := rtp.New(rtp.Options{
		Bind:    a.BindIP(),
		Port:    int(lua.LVAsNumber(opts.RawGetString("rtp_port"))),
		LocalIP: a.LocalAddr().Addr(),
		Tap:     e.Tap,
	})
	if err != nil {
		a.Close()
		L.RaiseError("UA %s: %v", name, err)
	}

	obj := &uaObj{sip: a, rtp: session}
	e.uaList = append(e.uaList, obj)
	ud := L.NewUserData()
	ud.Value = obj
	L.SetMetatable(ud, L.GetTypeMetatable("ua"))
	L.Push(ud)
	return 1
}

// sendOptions are the opts of send and render.
type sendOptions struct {
	raw bool
	to  string
}

func optSendOptions(L *lua.LState, n int) sendOptions {
	t := L.OptTable(n, nil)
	if t == nil {
		return sendOptions{}
	}
	return sendOptions{raw: lua.LVAsBool(t.RawGetString("raw")), to: lua.LVAsString(t.RawGetString("to"))}
}

// a:send(template_or_message [, vars [, opts]]) -> the sent message
func (e *Env) uaSend(L *lua.LState) int {
	a := checkUA(L, 1)
	opts := optSendOptions(L, 4)
	var datagram []byte
	var m *sip.Message
	if _, isMessage := L.Get(2).(*lua.LUserData); isMessage {
		m = checkMessage(L, 2).msg.Clone()
		if !opts.raw {
			m.Set("Content-Length", strconv.Itoa(len(m.Body)))
		}
		datagram = m.Bytes()
	} else {
		r := e.newRenderer(L, a, L.OptTable(3, nil))
		tpl := L.CheckString(2)
		if opts.raw {
			datagram = []byte(r.expand(tpl))
			m, _ = sip.ParseText(datagram) // only for logs; nil when not valid SIP
		} else {
			m = r.message(tpl)
			datagram = m.Bytes()
		}
	}

	dst := e.destination(L, a, m, opts.to)
	at, err := a.sip.Send(datagram, m, dst)
	if err != nil {
		L.RaiseError("%v", err)
	}
	if m == nil {
		return 0
	}
	L.Push(newMessage(L, m, netip.AddrPort{}, at))
	return 1
}

// destination picks where a send goes: opts.to, else the UA's rule
// (requests to the remote, responses to the request's source).
func (e *Env) destination(L *lua.LState, a *uaObj, m *sip.Message, to string) netip.AddrPort {
	if to != "" {
		dst, err := ua.ParseAddrPort(to)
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

// a:render(template [, vars [, opts]]) -> a message, not sent
func (e *Env) uaRender(L *lua.LState) int {
	a := checkUA(L, 1)
	r := e.newRenderer(L, a, L.OptTable(3, nil))
	tpl := L.CheckString(2)
	var m *sip.Message
	if optSendOptions(L, 4).raw {
		var err error
		if m, err = sip.ParseText([]byte(r.expand(tpl))); err != nil {
			L.RaiseError("render: %v", err)
		}
	} else {
		m = r.message(tpl)
	}
	L.Push(newMessage(L, m, netip.AddrPort{}, time.Time{}))
	return 1
}

// a:reply(req, code [, opts]) -> the sent response
func (e *Env) uaReply(L *lua.LState) int {
	a := checkUA(L, 1)
	req := checkMessage(L, 2)
	code := L.CheckInt(3)
	opts := L.OptTable(4, L.NewTable())
	r := e.newRenderer(L, a, nil)

	resp := sip.NewResponse(req.msg, code, lua.LVAsString(opts.RawGetString("reason")), a.sip.Tag())
	if sip.EstablishesDialog(req.msg, code) {
		resp.Add("Contact", fmt.Sprintf("<sip:%s>", a.sip.LocalAddr()))
	}
	applyOptions(L, r, resp, opts)

	dst := req.src
	if !dst.IsValid() { // a request built by the script itself
		dst = e.destination(L, a, resp, "")
	}
	at, err := a.sip.Send(resp.Bytes(), resp, dst)
	if err != nil {
		L.RaiseError("%v", err)
	}
	L.Push(newMessage(L, resp, netip.AddrPort{}, at))
	return 1
}

// a:cancel(invite [, opts]) -> the sent CANCEL
func (e *Env) uaCancel(L *lua.LState) int {
	a := checkUA(L, 1)
	invite := checkInvite(L, 2, "cancel")
	return e.sendBuilt(L, a, sip.NewCancel(invite), L.OptTable(3, L.NewTable()))
}

// a:ack(invite, response [, opts]) -> the sent ACK
func (e *Env) uaAck(L *lua.LState) int {
	a := checkUA(L, 1)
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
	return e.sendBuilt(L, a, sip.NewAck(invite, resp, a.sip.NewBranch()), L.OptTable(4, L.NewTable()))
}

// checkInvite returns argument n, which must be an INVITE.
func checkInvite(L *lua.LState, n int, fn string) *sip.Message {
	m := checkMessage(L, n).msg
	if m.Method() != "INVITE" {
		L.ArgError(n, fn+": want the INVITE, got "+m.Summary())
	}
	return m
}

// sendBuilt applies opts to a request built by siptwin and sends it, as
// send does: to opts.to, else to the remote.
func (e *Env) sendBuilt(L *lua.LState, a *uaObj, m *sip.Message, opts *lua.LTable) int {
	applyOptions(L, e.newRenderer(L, a, nil), m, opts)
	dst := e.destination(L, a, m, lua.LVAsString(opts.RawGetString("to")))
	at, err := a.sip.Send(m.Bytes(), m, dst)
	if err != nil {
		L.RaiseError("%v", err)
	}
	L.Push(newMessage(L, m, netip.AddrPort{}, at))
	return 1
}

// applyOptions applies the options of reply, cancel and ack to a message
// siptwin built: headers, remove, then the body (sdp, or body with
// content_type). It sets Content-Length.
func applyOptions(L *lua.LState, r *renderer, m *sip.Message, opts *lua.LTable) {
	applyHeaders(L, r, m, opts.RawGetString("headers"))
	if remove, ok := opts.RawGetString("remove").(*lua.LTable); ok {
		remove.ForEach(func(_, name lua.LValue) { m.Remove(name.String()) })
	}
	switch body := opts.RawGetString("sdp").(type) {
	case lua.LString:
		m.Body = []byte(withCRLF(r.expand(string(body))))
		m.Set("Content-Type", "application/sdp")
	case *lua.LUserData:
		m.Body = []byte(checkSDPValue(L, body).String())
		m.Set("Content-Type", "application/sdp")
	}
	if body, ok := opts.RawGetString("body").(lua.LString); ok {
		m.Body = []byte(r.expand(string(body)))
		if ct := lua.LVAsString(opts.RawGetString("content_type")); ct != "" {
			m.Set("Content-Type", ct)
		}
	}
	m.Set("Content-Length", strconv.Itoa(len(m.Body)))
}

// applyHeaders applies the headers option: a string of header lines
// (rendered as a template, order kept) or a table {name = value} (applied
// in name order). Each header replaces the headers of the same name.
func applyHeaders(L *lua.LState, r *renderer, m *sip.Message, v lua.LValue) {
	switch headers := v.(type) {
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
		headers.ForEach(func(k, _ lua.LValue) { names = append(names, k.String()) })
		slices.Sort(names)
		for _, name := range names {
			m.Set(name, L.ToStringMeta(headers.RawGetString(name)).String())
		}
	}
}

// a:expect(spec) -> the received message
func (e *Env) uaExpect(L *lua.LState) int {
	a := checkUA(L, 1)
	spec := parseSpec(L, 2)
	in, err := a.sip.Expect(e.ctx, spec)
	if err != nil {
		if e.ctx.Err() != nil {
			interrupted(L)
		}
		e.failNow(L, err.Error())
	}
	L.Push(newReceived(L, in))
	return 1
}

// a:expect_none(ms)
func (e *Env) uaExpectNone(L *lua.LState) int {
	a := checkUA(L, 1)
	ms := L.CheckNumber(2)
	if err := a.sip.ExpectNone(e.ctx, time.Duration(float64(ms)*float64(time.Millisecond))); err != nil {
		if e.ctx.Err() != nil {
			interrupted(L)
		}
		e.failNow(L, err.Error())
	}
	return 0
}

const specUsage = `expect a method ("INVITE"), a status (200) or a table ({200, 486, method = "INVITE"})`

// parseSpec reads "INVITE", 200 or {200, 486, method=, skip=, timeout=}.
func parseSpec(L *lua.LState, n int) ua.Spec {
	spec := ua.Spec{Timeout: 5 * time.Second}
	t, ok := L.Get(n).(*lua.LTable)
	if !ok {
		t = L.NewTable()
		t.Append(L.Get(n))
	}
	spec.Method = lua.LVAsString(t.RawGetString("method"))
	if ms, ok := t.RawGetString("timeout").(lua.LNumber); ok {
		spec.Timeout = time.Duration(float64(ms) * float64(time.Millisecond))
	}
	if skip, ok := t.RawGetString("skip").(*lua.LTable); ok {
		skip.ForEach(func(_, s lua.LValue) { spec.Skip = append(spec.Skip, s.String()) })
	}
	for i := 1; i <= t.Len(); i++ {
		switch v := t.RawGetInt(i).(type) {
		case lua.LNumber, lua.LString:
			spec.Want = append(spec.Want, v.String())
		default:
			L.ArgError(n, specUsage)
		}
	}
	if len(spec.Want) == 0 {
		L.ArgError(n, specUsage)
	}
	return spec
}

// a:new_call()
func uaNewCall(L *lua.LState) int {
	checkUA(L, 1).sip.NewCall()
	return 0
}

func checkRTP(L *lua.LState, n int) *rtp.Session {
	if s, ok := L.CheckUserData(n).Value.(*rtp.Session); ok {
		return s
	}
	L.ArgError(n, "rtp expected")
	return nil
}

// a.rtp:start{ to = sdp, send = "silence" | "tone" | "echo" }
func (e *Env) rtpStart(L *lua.LState) int {
	session := checkRTP(L, 1)
	opts := L.CheckTable(2)
	to, ok := opts.RawGetString("to").(*lua.LUserData)
	if !ok {
		L.ArgError(2, "rtp:start needs to = <sdp>")
	}
	s := checkSDPValue(L, to)
	media, ok := s.Audio()
	if !ok {
		L.RaiseError("rtp:start: the SDP has no audio stream with a port")
	}
	addr := net.JoinHostPort(s.Connection(media), strconv.Itoa(media.Port()))
	dst, err := netip.ParseAddrPort(addr)
	if err != nil {
		L.RaiseError("rtp:start: the SDP audio address %q (from c= and m=) is not ip:port", addr)
	}
	var pt uint8
	switch media.G711() {
	case "0":
		pt = rtp.PCMU
	case "8":
		pt = rtp.PCMA
	default:
		L.RaiseError("rtp:start: the SDP offers neither PCMU (0) nor PCMA (8)")
	}
	var eventPT uint8
	if n, err := strconv.ParseUint(media.TelephoneEvent(), 10, 7); err == nil {
		eventPT = uint8(n)
	}
	mode := rtp.Mode(lua.LVAsString(opts.RawGetString("send")))
	switch mode {
	case "":
		mode = rtp.Silence
	case rtp.Silence, rtp.Tone, rtp.Echo:
	default:
		L.ArgError(2, `send must be "silence", "tone" or "echo"`)
	}
	session.Start(dst, pt, eventPT, mode)
	return 0
}

// a.rtp:dtmf(digits [, { duration = 100, pause = 100 }]) sends the digits
// as RFC 4733 telephone-events, and returns once the last is sent.
func (e *Env) rtpDTMF(L *lua.LState) int {
	session := checkRTP(L, 1)
	digits := L.CheckString(2)
	opts := L.OptTable(3, L.NewTable())
	duration, pause := 100*time.Millisecond, 100*time.Millisecond
	if ms, ok := opts.RawGetString("duration").(lua.LNumber); ok {
		duration = time.Duration(float64(ms) * float64(time.Millisecond))
	}
	if ms, ok := opts.RawGetString("pause").(lua.LNumber); ok {
		pause = time.Duration(float64(ms) * float64(time.Millisecond))
	}
	done, err := session.DTMF(digits, duration, pause)
	if err != nil {
		L.RaiseError("rtp:dtmf: %v", err)
	}
	select {
	case <-done:
	case <-e.ctx.Done():
		interrupted(L)
	}
	return 0
}

// a.rtp:stop()
func rtpStop(L *lua.LState) int {
	checkRTP(L, 1).Stop()
	return 0
}

// a.rtp:stats() -> {sent, received, lost, src}
func rtpStats(L *lua.LState) int {
	st := checkRTP(L, 1).Stats()
	t := L.NewTable()
	t.RawSetString("sent", lua.LNumber(st.Sent))
	t.RawSetString("received", lua.LNumber(st.Received))
	t.RawSetString("lost", lua.LNumber(st.Lost))
	if st.Source.IsValid() {
		t.RawSetString("src", lua.LString(st.Source.String()))
	}
	L.Push(t)
	return 1
}
