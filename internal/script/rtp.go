package script

import (
	"cmp"
	"fmt"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	lua "github.com/yuin/gopher-lua"

	"github.com/sipsolutions/siptwin/internal/capture"
	"github.com/sipsolutions/siptwin/internal/rtp"
	"github.com/sipsolutions/siptwin/internal/sdp"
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

	for name, index := range map[string]lua.LGFunction{
		"rtp.stats":       fieldsIndex("rtp:stats()", "src"),
		"rtp.rtcp":        fieldsIndex("rtp:stats().rtcp", "sender", "report", "cname"),
		"rtp.rtcp.sender": fieldsIndex("rtp:stats().rtcp.sender"),
		"rtp.rtcp.report": fieldsIndex("rtp:stats().rtcp.report", "rtt"),
	} {
		L.NewTypeMetatable(name).RawSetString("__index", L.NewFunction(index))
	}
	typesMT := L.NewTypeMetatable("rtp.payload_types")
	typesMT.RawSetString("__index", L.NewFunction(payloadTypesIndex))
}

// fieldsIndex runs for the fields a stats table lacks: the optional ones
// are nil until what they report arrives, and any other name is a mistake.
func fieldsIndex(table string, optional ...string) lua.LGFunction {
	return func(L *lua.LState) int {
		if key := L.CheckString(2); !slices.Contains(optional, key) {
			L.RaiseError("%s has no field %q", table, key)
		}
		return 0
	}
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

// a.rtp:start{ remote_sdp = sdp, local_sdp?, codec?, send = "silence" | "tone" | "echo" | "file.wav" | "file.pcap", rtcp?, rtcp_interval? }
func (e *Env) rtpStart(L *lua.LState) int {
	session := checkRTP(L, 1)
	opts := L.CheckTable(2)
	checkOptions(L, opts, "rtp:start", "remote_sdp", "local_sdp", "codec", "send", "rtcp", "rtcp_interval")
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
	media, localMedia, formats := remote.AudioWith(local)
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
	send := cmp.Or(stringOption(L, opts, "send"), string(rtp.Silence))
	var start func()
	switch file := e.path(send); strings.ToLower(filepath.Ext(send)) {
	case ".wav":
		samples := wavFile(L, file)
		start = func() { session.Play(dst, pt, eventPT, file, samples) }
	case ".pcap", ".pcapng":
		datagrams := pcapFile(L, file)
		start = func() { session.Replay(dst, pt, eventPT, file, datagrams) }
	default:
		switch mode := rtp.Mode(send); mode {
		case rtp.Silence, rtp.Tone, rtp.Echo:
			start = func() { session.Start(dst, pt, eventPT, mode) }
		default:
			L.ArgError(2, `send must be "silence", "tone", "echo", a .wav or a .pcap file`)
		}
	}
	interval := rtcpInterval(L, opts)
	if interval > 0 && send == string(rtp.Echo) {
		L.ArgError(2, `use either rtcp or send = "echo"`)
	}
	mux := localMedia != nil && hasAttr(media, "rtcp-mux") && hasAttr(localMedia, "rtcp-mux")
	var rtcpDst netip.AddrPort
	if interval > 0 || send == string(rtp.Echo) {
		if rtcpDst, err = rtcpDestination(media, dst, mux); err != nil {
			e.failNow(L, "rtp:start: "+err.Error())
		}
	}
	start()
	session.RTCP(rtcpDst, mux, interval)
	return 0
}

// path returns where a file the scenario names is: a relative path starts
// at the scenario's directory, so a scenario and its files move together.
func (e *Env) path(name string) string {
	if filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(e.Dir, name)
}

// wavFile reads the samples of a WAV file.
func wavFile(L *lua.LState, path string) []int16 {
	data, err := os.ReadFile(path) // #nosec G304 -- the scenario names the audio it plays
	if err != nil {
		L.RaiseError("rtp:start: %v", err)
	}
	samples, err := rtp.ParseWAV(data)
	if err != nil {
		L.RaiseError("rtp:start: %s: %v", path, err)
	}
	return samples
}

// pcapFile reads every UDP datagram of a capture, timed from the first.
func pcapFile(L *lua.LState, path string) []rtp.Recorded {
	datagrams, err := capture.ReadUDP(path)
	if err != nil {
		L.RaiseError("rtp:start: %v", err)
	}
	if len(datagrams) == 0 {
		L.RaiseError("rtp:start: %s has no UDP datagram", path)
	}
	recorded := make([]rtp.Recorded, len(datagrams))
	for i, d := range datagrams {
		recorded[i] = rtp.Recorded{At: d.Time.Sub(datagrams[0].Time), Datagram: d.Payload}
	}
	return recorded
}

// rtcpInterval reads rtcp and rtcp_interval: 0 when the session sends no
// reports, else 5000 ms by default, the minimum of RFC 3550 section 6.2.
func rtcpInterval(L *lua.LState, opts *lua.LTable) time.Duration {
	if !boolOption(L, opts, "rtcp", false) {
		if opts.RawGetString("rtcp_interval") != lua.LNil {
			L.ArgError(2, "rtcp_interval requires rtcp")
		}
		return 0
	}
	ms := numberOption(L, opts, "rtcp_interval", 5000)
	if ms < 20 {
		L.ArgError(2, fmt.Sprintf("rtcp_interval must be at least 20, got %v", ms))
	}
	return milliseconds(ms)
}

func hasAttr(m *sdp.Media, name string) bool {
	_, ok := m.Attr(name)
	return ok
}

// rtcpDestination returns where the UA's reports or echoed RTCP go: the
// RTP destination with rtcp-mux, else the port and address of a=rtcp
// (RFC 3605), else the RTP port + 1.
func rtcpDestination(media *sdp.Media, dst netip.AddrPort, mux bool) (netip.AddrPort, error) {
	if mux {
		return dst, nil
	}
	value, ok := media.Attr("rtcp")
	if !ok {
		return netip.AddrPortFrom(dst.Addr(), dst.Port()+1), nil
	}
	invalid := fmt.Errorf("a=rtcp:%s is not a port with an optional IN IP4 address", value)
	f := strings.Fields(value)
	if len(f) != 1 && (len(f) != 4 || f[1] != "IN" || f[2] != "IP4") {
		return netip.AddrPort{}, invalid
	}
	port, err := strconv.ParseUint(f[0], 10, 16)
	if err != nil || port == 0 {
		return netip.AddrPort{}, invalid
	}
	addr := dst.Addr()
	if len(f) == 4 {
		if addr, err = netip.ParseAddr(f[3]); err != nil || !addr.Is4() {
			return netip.AddrPort{}, invalid
		}
	}
	return netip.AddrPortFrom(addr, uint16(port)), nil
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

// a.rtp:stats() -> {sent, received, audible, lost, src, payload_types, digits, rtcp}
func rtpStats(L *lua.LState) int {
	st := checkRTP(L, 1).Stats()
	t := L.NewTable()
	t.RawSetString("sent", lua.LNumber(st.Sent))
	t.RawSetString("received", lua.LNumber(st.Received))
	t.RawSetString("audible", lua.LNumber(st.Audible))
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
	t.RawSetString("rtcp", rtcpStats(L, st.RTCP))
	L.SetMetatable(t, L.GetTypeMetatable("rtp.stats"))
	L.Push(t)
	return 1
}

// rtcpStats returns {received, sent, sender, report, cname, bye}. Jitter
// and the round-trip time are in milliseconds, on G.711's 8 kHz clock, and
// fraction_lost is a fraction of 1.
func rtcpStats(L *lua.LState, st rtp.RTCPStats) *lua.LTable {
	t := L.NewTable()
	t.RawSetString("received", lua.LNumber(st.Received))
	t.RawSetString("sent", lua.LNumber(st.Sent))
	if s := st.Sender; s != nil {
		sender := L.NewTable()
		sender.RawSetString("packets", lua.LNumber(s.Packets))
		sender.RawSetString("octets", lua.LNumber(s.Octets))
		L.SetMetatable(sender, L.GetTypeMetatable("rtp.rtcp.sender"))
		t.RawSetString("sender", sender)
	}
	if r := st.Report; r != nil {
		report := L.NewTable()
		report.RawSetString("fraction_lost", lua.LNumber(float64(r.FractionLost)/256))
		report.RawSetString("lost", lua.LNumber(r.Lost))
		report.RawSetString("highest_seq", lua.LNumber(r.HighestSeq))
		report.RawSetString("jitter", lua.LNumber(float64(r.Jitter)*1000/8000))
		if r.HasRTT {
			report.RawSetString("rtt", lua.LNumber(float64(r.RTT)/float64(time.Millisecond)))
		}
		L.SetMetatable(report, L.GetTypeMetatable("rtp.rtcp.report"))
		t.RawSetString("report", report)
	}
	if st.CNAME != "" {
		t.RawSetString("cname", lua.LString(st.CNAME))
	}
	t.RawSetString("bye", lua.LBool(st.Bye))
	L.SetMetatable(t, L.GetTypeMetatable("rtp.rtcp"))
	return t
}
