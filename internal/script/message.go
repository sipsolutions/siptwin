package script

import (
	"net/netip"
	"strings"
	"time"

	lua "github.com/yuin/gopher-lua"

	"github.com/sipsolutions/siptwin/internal/sdp"
	"github.com/sipsolutions/siptwin/internal/sip"
	"github.com/sipsolutions/siptwin/internal/ua"
)

// messageObj is the Lua object for a SIP message.
type messageObj struct {
	msg           *sip.Message
	src           netip.AddrPort // where the message came from; invalid for messages built here
	at            time.Time      // when the message was sent or received; zero for a message not sent
	retransmitted bool           // a copy of a message already received
}

func pushMessage(L *lua.LState, obj *messageObj) int {
	ud := L.NewUserData()
	ud.Value = obj
	L.SetMetatable(ud, L.GetTypeMetatable("message"))
	L.Push(ud)
	return 1
}

func pushReceived(L *lua.LState, in ua.Incoming) int {
	return pushMessage(L, &messageObj{msg: in.Msg, src: in.Src, at: in.At, retransmitted: in.Retransmitted})
}

func checkMessage(L *lua.LState, n int) *messageObj {
	if m, ok := L.CheckUserData(n).Value.(*messageObj); ok {
		return m
	}
	L.ArgError(n, "message expected")
	return nil
}

func openMessage(L *lua.LState) {
	methods := L.SetFuncs(L.NewTable(), map[string]lua.LGFunction{
		"header":      maxArgs(3, msgHeader),
		"headers":     maxArgs(2, msgHeaders),
		"copy":        maxArgs(2, msgCopy),
		"param":       maxArgs(3, msgParam),
		"uri_param":   maxArgs(3, msgURIParam),
		"contact_uri": maxArgs(1, msgContactURI),
		"branch":      maxArgs(1, msgBranch),
		"route_set":   maxArgs(1, msgRouteSet),
		"set":         maxArgs(3, msgSet),
		"add":         maxArgs(3, msgAdd),
		"remove":      maxArgs(2, msgRemove),
		"authorize":   maxArgs(4, msgAuthorize),
	})
	mt := L.NewTypeMetatable("message")
	mt.RawSetString("__index", L.NewFunction(func(L *lua.LState) int {
		m := checkMessage(L, 1)
		key := L.CheckString(2)
		if fn := methods.RawGetString(key); fn != lua.LNil {
			L.Push(fn)
			return 1
		}
		L.Push(messageField(L, m, key))
		return 1
	}))
	mt.RawSetString("__newindex", L.NewFunction(msgSetField))
	mt.RawSetString("__tostring", L.NewFunction(func(L *lua.LState) int {
		L.Push(lua.LString(checkMessage(L, 1).msg.String()))
		return 1
	}))
}

// str returns nil for "", so that scripts can test absence with "if".
func str(s string) lua.LValue {
	if s == "" {
		return lua.LNil
	}
	return lua.LString(s)
}

func messageField(L *lua.LState, obj *messageObj, key string) lua.LValue {
	m := obj.msg
	switch key {
	case "method":
		return str(m.Method())
	case "status":
		if code := m.StatusCode(); code != 0 {
			return lua.LNumber(code)
		}
	case "reason":
		return str(m.Reason())
	case "uri":
		return str(m.RequestURI())
	case "call_id":
		return str(m.CallID())
	case "cseq":
		n, _ := m.CSeq()
		return lua.LNumber(n)
	case "cseq_method":
		_, method := m.CSeq()
		return str(method)
	case "from_tag":
		return str(m.FromTag())
	case "to_tag":
		return str(m.ToTag())
	case "from_user":
		return str(sip.URIUser(sip.AddrURI(m.Get("From"))))
	case "to_user":
		return str(sip.URIUser(sip.AddrURI(m.Get("To"))))
	case "body":
		return lua.LString(m.Body)
	case "sdp":
		// A fresh copy: editing it never changes the message.
		if m.HasSDP() {
			return newSDP(L, sdp.Parse(string(m.Body)))
		}
	case "src":
		if obj.src.IsValid() {
			return lua.LString(obj.src.String())
		}
	case "time":
		if !obj.at.IsZero() {
			return lua.LNumber(obj.at.UnixMilli())
		}
	case "retransmission":
		return lua.LBool(obj.retransmitted)
	default:
		L.RaiseError("message has no field %q", key)
	}
	return lua.LNil
}

// m.sdp = s and m.body = text
func msgSetField(L *lua.LState) int {
	m := checkMessage(L, 1).msg
	switch key := L.CheckString(2); key {
	case "sdp":
		switch v := L.Get(3).(type) {
		case *lua.LNilType:
			m.Body = nil
			m.Remove("Content-Type")
		case lua.LString:
			setSDP(m, withCRLF(string(v)))
		case *lua.LUserData:
			setSDP(m, checkSDPValue(L, v).String())
		default:
			L.ArgError(3, "sdp must be an sdp object, a string or nil")
		}
	case "body":
		m.Body = []byte(L.CheckString(3))
	default:
		L.RaiseError("message field %q cannot be set (use set, add or remove for headers)", key)
	}
	m.UpdateContentLength()
	return 0
}

func setSDP(m *sip.Message, text string) {
	m.Body = []byte(text)
	m.Set("Content-Type", "application/sdp")
}

// withCRLF ends every line with CRLF, as SDP requires.
func withCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\n", "\r\n")
	if s != "" && !strings.HasSuffix(s, "\r\n") {
		s += "\r\n"
	}
	return s
}

// m:header(name [, i]) -> the i-th value (default 1), or nil
func msgHeader(L *lua.LState) int {
	m := checkMessage(L, 1).msg
	values := m.Values(L.CheckString(2))
	i := L.OptInt(3, 1)
	if i < 1 || i > len(values) {
		L.Push(lua.LNil)
	} else {
		L.Push(lua.LString(values[i-1]))
	}
	return 1
}

// m:headers(name) -> a list of all values
func msgHeaders(L *lua.LState) int {
	t := L.NewTable()
	for _, v := range checkMessage(L, 1).msg.Values(L.CheckString(2)) {
		t.Append(lua.LString(v))
	}
	L.Push(t)
	return 1
}

// m:copy(name) -> the original header lines, joined with CRLF ("" when absent)
func msgCopy(L *lua.LState) int {
	lines := checkMessage(L, 1).msg.Lines(L.CheckString(2))
	L.Push(lua.LString(strings.Join(lines, "\r\n")))
	return 1
}

// m:param(name, p) -> a header parameter of the first value ("" for a flag), or nil
func msgParam(L *lua.LState) int {
	value, ok := sip.HeaderParam(checkMessage(L, 1).msg.Get(L.CheckString(2)), L.CheckString(3))
	pushOptional(L, value, ok)
	return 1
}

// m:uri_param(name, p) -> a URI parameter of the first value, or nil
func msgURIParam(L *lua.LState) int {
	value, ok := sip.URIParam(checkMessage(L, 1).msg.Get(L.CheckString(2)), L.CheckString(3))
	pushOptional(L, value, ok)
	return 1
}

func pushOptional(L *lua.LState, value string, ok bool) {
	if ok {
		L.Push(lua.LString(value))
	} else {
		L.Push(lua.LNil)
	}
}

// m:contact_uri() -> the first Contact URI, or nil
func msgContactURI(L *lua.LState) int {
	L.Push(str(checkMessage(L, 1).msg.ContactURI()))
	return 1
}

// m:branch() -> the top Via branch, or nil
func msgBranch(L *lua.LState) int {
	L.Push(str(checkMessage(L, 1).msg.Branch()))
	return 1
}

// m:route_set() -> "Route:" lines for requests in the dialog ("" when none)
func msgRouteSet(L *lua.LState) int {
	var lines []string
	for _, route := range checkMessage(L, 1).msg.RouteSet() {
		lines = append(lines, "Route: "+route)
	}
	L.Push(lua.LString(strings.Join(lines, "\r\n")))
	return 1
}

// m:set(name, value) replaces every header of that name
func msgSet(L *lua.LState) int {
	checkMessage(L, 1).msg.Set(L.CheckString(2), L.ToStringMeta(L.Get(3)).String())
	return 0
}

// m:add(name, value) appends a header
func msgAdd(L *lua.LState) int {
	checkMessage(L, 1).msg.Add(L.CheckString(2), L.ToStringMeta(L.Get(3)).String())
	return 0
}

// m:remove(name) deletes every header of that name
func msgRemove(L *lua.LState) int {
	checkMessage(L, 1).msg.Remove(L.CheckString(2))
	return 0
}

// m:authorize(challenge, user, password) adds the digest credentials that
// answer challenge, a 401 or 407
func msgAuthorize(L *lua.LState) int {
	m := checkMessage(L, 1).msg
	challenge := checkMessage(L, 2).msg
	user := L.CheckString(3)
	if L.Get(4) == lua.LNil {
		L.RaiseError("authorize: no password")
	}
	if err := sip.Authorize(m, challenge, user, L.CheckString(4)); err != nil {
		L.RaiseError("%v", err)
	}
	return 0
}
