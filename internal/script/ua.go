package script

import (
	lua "github.com/yuin/gopher-lua"

	"siptwin/internal/rtp"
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

// ua{ name, bind?, remote?, rtp_port?, auto_options?, auto_answer?, auto_retransmit? }
func (e *Env) newUA(L *lua.LState) int {
	opts := L.CheckTable(1)
	checkOptions(L, opts, "ua", "name", "bind", "remote", "rtp_port", "auto_options", "auto_answer", "auto_retransmit")
	name := stringOption(L, opts, "name")
	if name == "" {
		L.ArgError(1, "ua{} needs a name")
	}
	rtpPort := int(numberOption(L, opts, "rtp_port", 0))
	a, err := ua.New(ua.Options{
		Name:           name,
		Bind:           stringOption(L, opts, "bind"),
		Remote:         stringOption(L, opts, "remote"),
		AutoOptions:    boolOption(L, opts, "auto_options", true),
		AutoAnswer:     boolOption(L, opts, "auto_answer", false),
		AutoRetransmit: boolOption(L, opts, "auto_retransmit", true),
		OldCallIDs:     e.OldCallIDs,
		Tap:            e.Tap,
		OnEvent:        e.OnEvent,
	})
	if err != nil {
		L.RaiseError("%v", err)
	}
	session, err := rtp.New(rtp.Options{
		Bind:    a.BindIP(),
		Port:    rtpPort,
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

// a:new_call()
func uaNewCall(L *lua.LState) int {
	checkUA(L, 1).sip.NewCall()
	return 0
}
