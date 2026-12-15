package script

import (
	"net"
	"net/netip"
	"strconv"
	"time"

	lua "github.com/yuin/gopher-lua"

	"siptwin/internal/rtp"
)

func (e *Env) openRTP(L *lua.LState) {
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
	duration := durationOption(opts, "duration", 100*time.Millisecond)
	pause := durationOption(opts, "pause", 100*time.Millisecond)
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
