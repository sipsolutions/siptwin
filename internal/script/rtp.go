package script

import (
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"

	lua "github.com/yuin/gopher-lua"

	"siptwin/internal/rtp"
	"siptwin/internal/sdp"
)

func (e *Env) openRTP(L *lua.LState) {
	methods := L.SetFuncs(L.NewTable(), map[string]lua.LGFunction{
		"start": maxArgs(2, e.rtpStart),
		"stop":  maxArgs(1, rtpStop),
		"stats": maxArgs(1, rtpStats),
		"dtmf":  maxArgs(3, e.rtpDTMF),
	})
	rtpMT := L.NewTypeMetatable("rtp")
	rtpMT.RawSetString("__index", L.NewFunction(func(L *lua.LState) int {
		key := L.CheckString(2)
		fn := methods.RawGetString(key)
		if fn == lua.LNil {
			L.RaiseError("rtp has no field %q", key)
		}
		L.Push(fn)
		return 1
	}))

	statsMT := L.NewTypeMetatable("rtp.stats")
	statsMT.RawSetString("__index", L.NewFunction(statsIndex))
	typesMT := L.NewTypeMetatable("rtp.payload_types")
	typesMT.RawSetString("__index", L.NewFunction(payloadTypesIndex))
}

// statsIndex runs for the fields a stats table lacks: src is nil until a
// packet arrives, and any other name is a mistake.
func statsIndex(L *lua.LState) int {
	if key := L.CheckString(2); key != "src" {
		L.RaiseError("rtp:stats() has no field %q", key)
	}
	return 0
}

// payloadTypesIndex runs for the payload types that never arrived: they
// count 0, so that a test compares counts without testing for nil.
func payloadTypesIndex(L *lua.LState) int {
	key := L.Get(2)
	if n, ok := key.(lua.LNumber); !ok || float64(n) != math.Trunc(float64(n)) || n < 0 || n > 127 {
		L.RaiseError("payload_types is indexed by a payload type from 0 to 127, got %q", key.String())
	}
	L.Push(lua.LNumber(0))
	return 1
}

func checkRTP(L *lua.LState, n int) *rtp.Session {
	if s, ok := L.CheckUserData(n).Value.(*rtp.Session); ok {
		return s
	}
	L.ArgError(n, "rtp expected")
	return nil
}

// a.rtp:start{ remote_sdp = sdp, local_sdp?, codec?, send = "silence" | "tone" | "echo" }
func (e *Env) rtpStart(L *lua.LState) int {
	session := checkRTP(L, 1)
	opts := L.CheckTable(2)
	checkOptions(L, opts, "rtp:start", "remote_sdp", "local_sdp", "codec", "send")
	ud, ok := opts.RawGetString("remote_sdp").(*lua.LUserData)
	if !ok {
		L.ArgError(2, "rtp:start needs remote_sdp = <sdp>")
	}
	remote := checkSDPValue(L, ud)
	var local *sdp.SDP
	if v := opts.RawGetString("local_sdp"); v != lua.LNil {
		ud, ok := v.(*lua.LUserData)
		if !ok {
			L.ArgError(2, "rtp:start: local_sdp must be an SDP object")
		}
		local = checkSDPValue(L, ud)
	}
	media, _, formats := remote.AudioWith(local)
	if media == nil {
		if local != nil {
			e.failNow(L, fmt.Sprintf("rtp:start: no common PCMU or PCMA audio stream in local SDP (%s) and remote SDP (%s)", local.Summary(), remote.Summary()))
		}
		e.failNow(L, "rtp:start: the remote SDP has no audio stream with a non-zero port and PCMU (0) or PCMA (8): "+remote.Summary())
	}
	addr := net.JoinHostPort(remote.Connection(media), strconv.Itoa(media.Port()))
	dst, err := netip.ParseAddrPort(addr)
	if err != nil {
		L.RaiseError("rtp:start: the SDP audio address %q (from c= and m=) is not ip:port", addr)
	}
	var pt uint8
	codec := stringOrNumberOption(L, opts, "codec")
	if codec == "" {
		codec = sdp.G711(formats)
	}
	switch codec {
	case "0":
		pt = rtp.PCMU
	case "8":
		pt = rtp.PCMA
	default:
		L.ArgError(2, "rtp:start: unsupported codec "+codec+" (expected 0 or 8)")
	}
	if !slices.Contains(formats, codec) {
		source := "remote SDP"
		if local != nil {
			source = "negotiated"
		}
		e.failNow(L, fmt.Sprintf("rtp:start: selected payload type %s is missing from %s audio formats %v", codec, source, formats))
	}
	var eventPT uint8
	event := media.TelephoneEvent()
	if n, err := strconv.ParseUint(event, 10, 7); err == nil && slices.Contains(formats, event) {
		eventPT = uint8(n)
	}
	mode := rtp.Mode(stringOption(L, opts, "send"))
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
	checkOptions(L, opts, "rtp:dtmf", "duration", "pause")
	duration := milliseconds(numberOption(L, opts, "duration", 100))
	pause := milliseconds(numberOption(L, opts, "pause", 100))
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

// a.rtp:stats() -> {sent, received, lost, src, payload_types, digits}
func rtpStats(L *lua.LState) int {
	st := checkRTP(L, 1).Stats()
	t := L.NewTable()
	t.RawSetString("sent", lua.LNumber(st.Sent))
	t.RawSetString("received", lua.LNumber(st.Received))
	t.RawSetString("lost", lua.LNumber(st.Lost))
	if st.Source.IsValid() {
		t.RawSetString("src", lua.LString(st.Source.String()))
	}
	types := L.NewTable()
	for pt, n := range st.PayloadTypes {
		types.RawSet(lua.LNumber(pt), lua.LNumber(n))
	}
	L.SetMetatable(types, L.GetTypeMetatable("rtp.payload_types"))
	t.RawSetString("payload_types", types)
	t.RawSetString("digits", lua.LString(st.Digits))
	L.SetMetatable(t, L.GetTypeMetatable("rtp.stats"))
	L.Push(t)
	return 1
}
