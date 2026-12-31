package script

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"time"

	lua "github.com/yuin/gopher-lua"

	"github.com/sipsolutions/siptwin/internal/rtp"
	"github.com/sipsolutions/siptwin/internal/ua"
)

// uaObj is the Lua object returned by ua{}.
type uaObj struct {
	sip *ua.UA
	rtp *rtp.Session
	reg registration // a:register state (register.go)
}

func (e *Env) openUA(L *lua.LState) {
	methods := L.SetFuncs(L.NewTable(), map[string]lua.LGFunction{
		"send":        maxArgs(4, e.uaSend),
		"render":      maxArgs(3, e.uaRender),
		"reply":       maxArgs(4, e.uaReply),
		"challenge":   maxArgs(3, e.uaChallenge),
		"cancel":      maxArgs(3, e.uaCancel),
		"ack":         maxArgs(4, e.uaAck),
		"bye":         maxArgs(3, e.dialogRequest("BYE", "bye")),
		"reinvite":    maxArgs(3, e.dialogRequest("INVITE", "reinvite")),
		"prack":       maxArgs(3, e.dialogRequest("PRACK", "prack")),
		"expect":      maxArgs(2, e.uaExpect),
		"expect_none": maxArgs(2, e.uaExpectNone),
		"register":    maxArgs(2, e.uaRegister),
		"new_call":    maxArgs(1, uaNewCall),
	})
	mt := L.NewTypeMetatable("ua")
	mt.RawSetString("__index", L.NewFunction(func(L *lua.LState) int {
		a := checkUA(L, 1)
		key := L.CheckString(2)
		if fn := methods.RawGetString(key); fn != lua.LNil {
			L.Push(fn)
			return 1
		}
		v, ok := uaField(L, a, key)
		if !ok {
			L.RaiseError("ua has no field %q", key)
		}
		L.Push(v)
		return 1
	}))
	mt.RawSetString("__tostring", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString("ua " + checkUA(L, 1).sip.Name()))
		return 1
	}))
}

// uaField returns the read-only fields of a UA. ok is false when the UA
// has no field of that name; a field it has can still be nil, as
// remote_ip is without a remote.
func uaField(L *lua.LState, a *uaObj, key string) (v lua.LValue, ok bool) {
	local := a.sip.LocalAddr()
	switch key {
	case "name":
		return lua.LString(a.sip.Name()), true
	case "local_ip":
		return lua.LString(local.Addr().String()), true
	case "local_port":
		return lua.LNumber(local.Port()), true
	case "remote_ip", "remote_port":
		remote := a.sip.Remote()
		if !remote.IsValid() {
			return lua.LNil, true
		}
		if key == "remote_ip" {
			return lua.LString(remote.Addr().String()), true
		}
		return lua.LNumber(remote.Port()), true
	case "rtp_port":
		return lua.LNumber(a.rtp.Port()), true
	case "call_id":
		return lua.LString(a.sip.CallID()), true
	case "tag":
		return lua.LString(a.sip.Tag()), true
	case "rtp":
		ud := L.NewUserData()
		ud.Value = a.rtp
		L.SetMetatable(ud, L.GetTypeMetatable("rtp"))
		return ud, true
	}
	return lua.LNil, false
}

func checkUA(L *lua.LState, n int) *uaObj {
	if a, ok := L.CheckUserData(n).Value.(*uaObj); ok {
		return a
	}
	L.ArgError(n, "ua expected")
	return nil
}

// ua{ name, transport?, bind?, remote?, rtp_port?, auto_options?,
// auto_retransmit?, t1?, t2?, tls? }
func (e *Env) newUA(L *lua.LState) int {
	opts := L.CheckTable(1)
	checkOptions(L, opts, "ua", "name", "transport", "bind", "remote", "rtp_port", "auto_options", "auto_retransmit", "t1", "t2", "tls")
	name := stringOption(L, opts, "name")
	if name == "" {
		L.ArgError(1, "ua{} needs a name")
	}
	transport, tap := e.transport(L, opts)
	rtpPort := intOption(L, opts, "rtp_port", 0)
	t1, t2 := retransmitTimers(L, opts)
	a, err := ua.New(ua.Options{
		Name:           name,
		Transport:      transport,
		TLS:            e.tlsOptions(L, opts, transport),
		Bind:           stringOption(L, opts, "bind"),
		Remote:         stringOption(L, opts, "remote"),
		AutoOptions:    boolOption(L, opts, "auto_options", true),
		AutoRetransmit: boolOption(L, opts, "auto_retransmit", true),
		T1:             t1,
		T2:             t2,
		OldCallIDs:     e.OldCallIDs,
		Tap:            tap,
		OnEvent:        e.OnEvent,
		OnBind:         e.OnBind,
	})
	if err != nil {
		L.RaiseError("%v", err)
	}
	session, err := rtp.New(rtp.Options{
		Bind:    a.BindIP(),
		Port:    rtpPort,
		LocalIP: a.LocalAddr().Addr(),
		CNAME:   name + "@" + a.LocalAddr().Addr().String(),
		Tap:     e.TapUDP,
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

// transport reads the transport option, and picks how its messages are
// captured.
func (e *Env) transport(L *lua.LState, opts *lua.LTable) (string, Tap) {
	name, ok := lookupStringOption(L, opts, "transport")
	switch {
	case !ok || name == ua.UDP:
		return ua.UDP, e.TapUDP
	case name == ua.TCP || name == ua.TLS:
		return name, e.TapTCP
	}
	L.RaiseError(`transport must be "udp", "tcp" or "tls", got %q`, name)
	return "", nil
}

// tlsOptions reads tls = { ca?, server_name?, verify?, cert?, key? }. It
// returns nil without it.
func (e *Env) tlsOptions(L *lua.LState, opts *lua.LTable, transport string) *tls.Config {
	t := tableOption(L, opts, "tls")
	if t == nil {
		return nil
	}
	if transport != ua.TLS {
		L.RaiseError(`tls requires transport = "tls"`)
	}
	checkOptions(L, t, "tls", "ca", "server_name", "verify", "cert", "key")
	config := &tls.Config{
		ServerName:         stringOption(L, t, "server_name"),
		InsecureSkipVerify: !boolOption(L, t, "verify", true), // #nosec G402 -- the scenario asks for it with verify = false
	}
	if ca, ok := lookupStringOption(L, t, "ca"); ok {
		pem, err := os.ReadFile(e.path(ca)) // #nosec G304 -- the scenario names its CA file
		if err != nil {
			L.RaiseError("tls: ca: %v", err)
		}
		config.RootCAs = x509.NewCertPool()
		if !config.RootCAs.AppendCertsFromPEM(pem) {
			L.RaiseError("tls: ca: no certificate in %s", ca)
		}
	}
	cert, hasCert := lookupStringOption(L, t, "cert")
	key, hasKey := lookupStringOption(L, t, "key")
	if hasCert != hasKey {
		L.RaiseError("tls: cert and key go together")
	}
	if hasCert {
		pair, err := tls.LoadX509KeyPair(e.path(cert), e.path(key))
		if err != nil {
			L.RaiseError("tls: cert and key: %v", err)
		}
		config.Certificates = []tls.Certificate{pair}
	}
	return config
}

// retransmitTimers reads t1 and t2, in milliseconds, with the defaults
// of RFC 3261 section 17: 500 and 4000. T2 caps an interval that starts
// at T1, so it cannot be shorter.
func retransmitTimers(L *lua.LState, opts *lua.LTable) (t1, t2 time.Duration) {
	ms1 := numberOption(L, opts, "t1", lua.LNumber(ua.DefaultT1.Milliseconds()))
	ms2 := numberOption(L, opts, "t2", lua.LNumber(ua.DefaultT2.Milliseconds()))
	t1, t2 = milliseconds(ms1), milliseconds(ms2)
	if t1 <= 0 {
		L.RaiseError("t1 must be above 0, got %v", ms1)
	}
	if t2 < t1 {
		L.RaiseError("t2 (%v) must be at least t1 (%v)", ms2, ms1)
	}
	return t1, t2
}

// a:new_call()
func uaNewCall(L *lua.LState) int {
	checkUA(L, 1).sip.NewCall()
	return 0
}
