package script

import (
	lua "github.com/yuin/gopher-lua"

	"github.com/sipsolutions/siptwin/internal/sdp"
)

func newSDP(L *lua.LState, s *sdp.SDP) *lua.LUserData {
	ud := L.NewUserData()
	ud.Value = s
	L.SetMetatable(ud, L.GetTypeMetatable("sdp"))
	return ud
}

func checkSDPValue(L *lua.LState, ud *lua.LUserData) *sdp.SDP {
	s, ok := ud.Value.(*sdp.SDP)
	if !ok {
		L.RaiseError("sdp object expected")
	}
	return s
}

func checkSDP(L *lua.LState, n int) *sdp.SDP {
	return checkSDPValue(L, L.CheckUserData(n))
}

func checkMedia(L *lua.LState, n int) *sdp.Media {
	if m, ok := L.CheckUserData(n).Value.(*sdp.Media); ok {
		return m
	}
	L.ArgError(n, "sdp media section expected")
	return nil
}

// openSDP installs the sdp module and the sdp and media objects.
func openSDP(L *lua.LState) {
	L.SetGlobal("sdp", L.SetFuncs(L.NewTable(), map[string]lua.LGFunction{
		"parse":  maxArgs(1, sdpParse),
		"answer": maxArgs(2, sdpAnswer),
	}))

	sdpMethods := L.SetFuncs(L.NewTable(), map[string]lua.LGFunction{
		"get": maxArgs(2, sdpGet),
		"set": maxArgs(3, sdpSet),
		"add": maxArgs(2, sdpAdd),
	})
	mt := L.NewTypeMetatable("sdp")
	mt.RawSetString("__index", L.NewFunction(func(L *lua.LState) int {
		s := checkSDP(L, 1)
		key := L.CheckString(2)
		if fn := sdpMethods.RawGetString(key); fn != lua.LNil {
			L.Push(fn)
			return 1
		}
		if key != "media" {
			L.RaiseError("sdp has no field %q", key)
		}
		// s.media[i] are views into s: editing them edits s.
		list := L.NewTable()
		for _, m := range s.Media {
			ud := L.NewUserData()
			ud.Value = m
			L.SetMetatable(ud, L.GetTypeMetatable("sdp.media"))
			list.Append(ud)
		}
		L.Push(list)
		return 1
	}))
	mt.RawSetString("__tostring", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString(checkSDP(L, 1).String()))
		return 1
	}))

	mediaMethods := L.SetFuncs(L.NewTable(), map[string]lua.LGFunction{
		"get":         maxArgs(2, mediaGet),
		"set":         maxArgs(3, mediaSet),
		"add":         maxArgs(2, mediaAdd),
		"set_attr":    maxArgs(3, mediaSetAttr),
		"remove_attr": maxArgs(2, mediaRemoveAttr),
	})
	mediaMT := L.NewTypeMetatable("sdp.media")
	mediaMT.RawSetString("__index", L.NewFunction(func(L *lua.LState) int {
		m := checkMedia(L, 1)
		switch key := L.CheckString(2); key {
		case "port":
			L.Push(lua.LNumber(m.Port()))
		case "kind":
			L.Push(lua.LString(m.Kind()))
		default:
			fn := mediaMethods.RawGetString(key)
			if fn == lua.LNil {
				L.RaiseError("media section has no field %q", key)
			}
			L.Push(fn)
		}
		return 1
	}))
	mediaMT.RawSetString("__newindex", L.NewFunction(func(L *lua.LState) int {
		if L.CheckString(2) != "port" {
			L.RaiseError("only port can be set on a media section")
		}
		checkMedia(L, 1).SetPort(L.CheckInt(3))
		return 0
	}))
}

// sdp.parse(text)
func sdpParse(L *lua.LState) int {
	L.Push(newSDP(L, sdp.Parse(L.CheckString(1))))
	return 1
}

// sdp.answer(offer, { ip = ..., port = ... })
func sdpAnswer(L *lua.LState) int {
	offer := checkSDP(L, 1)
	opts := L.CheckTable(2)
	checkOptions(L, opts, "sdp.answer", "ip", "port")
	ip := stringOption(L, opts, "ip")
	port := intOption(L, opts, "port", 0)
	if ip == "" || port == 0 {
		L.ArgError(2, "sdp.answer needs ip and port")
	}
	L.Push(newSDP(L, sdp.Answer(offer, ip, port)))
	return 1
}

// s:get(type) -> the first line of that type, or nil
func sdpGet(L *lua.LState) int {
	L.Push(str(checkSDP(L, 1).Get(L.CheckString(2))))
	return 1
}

// s:set(type, value) replaces every line of that type, session and media
func sdpSet(L *lua.LState) int {
	checkSDP(L, 1).Set(L.CheckString(2), L.ToStringMeta(L.Get(3)).String())
	return 0
}

// s:add("a=...") appends to the session section
func sdpAdd(L *lua.LState) int {
	checkSDP(L, 1).Add(L.CheckString(2))
	return 0
}

func mediaGet(L *lua.LState) int {
	L.Push(str(checkMedia(L, 1).Get(L.CheckString(2))))
	return 1
}

func mediaSet(L *lua.LState) int {
	checkMedia(L, 1).Set(L.CheckString(2), L.ToStringMeta(L.Get(3)).String())
	return 0
}

func mediaAdd(L *lua.LState) int {
	checkMedia(L, 1).Add(L.CheckString(2))
	return 0
}

// m:set_attr(name [, value]) replaces or adds a=name:value
func mediaSetAttr(L *lua.LState) int {
	value := ""
	if v := L.Get(3); v != lua.LNil {
		value = L.ToStringMeta(v).String()
	}
	checkMedia(L, 1).SetAttr(L.CheckString(2), value)
	return 0
}

func mediaRemoveAttr(L *lua.LState) int {
	checkMedia(L, 1).RemoveAttr(L.CheckString(2))
	return 0
}
