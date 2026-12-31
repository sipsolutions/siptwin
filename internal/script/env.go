// Package script is the Lua API of siptwin scenarios: ua{}, messages,
// templates, sdp, rtp and the helpers sleep, log, check, the check_
// helpers and fail.
//
// One Env holds the state of one running test file. Everything here runs
// on the script goroutine, the only goroutine that touches the Lua state.
package script

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	lua "github.com/yuin/gopher-lua"

	"github.com/sipsolutions/siptwin/internal/ua"
)

// Tap captures what goes over the network.
type Tap = func(at time.Time, src, dst netip.AddrPort, data []byte)

// Env is the state of one running test file.
type Env struct {
	Dir        string // the scenario's directory, where relative paths start
	Vars       map[string]string
	OldCallIDs map[string]bool                     // Call-IDs of earlier files; read-only
	TapUDP     Tap                                 // captures SIP over UDP and RTP
	TapTCP     Tap                                 // captures SIP over TCP and TLS, decrypted
	OnBind     func(netip.AddrPort) netip.AddrPort // may supply a peer once the SIP socket is bound
	OnEvent    func(ua.Event)
	Log        func(text string) // receives log() output and check failures

	Failures []Failure // test failures, in order

	ctx       context.Context
	stop      *lua.LUserData // raised to end the file after a failure
	uaList    []*uaObj
	templates map[string]*lua.LFunction // compiled {{ }} expressions
}

// Failure is one test failure.
type Failure struct {
	Where string // "tests/call.lua:12"
	Msg   string
}

// Open installs the siptwin API in L.
func (e *Env) Open(ctx context.Context, L *lua.LState) {
	e.ctx = ctx
	e.stop = L.NewUserData()
	e.templates = make(map[string]*lua.LFunction)

	L.SetGlobal("ua", L.NewFunction(maxArgs(1, e.newUA)))
	L.SetGlobal("sleep", L.NewFunction(maxArgs(1, e.sleep)))
	L.SetGlobal("log", L.NewFunction(e.log))
	L.SetGlobal("check", L.NewFunction(maxArgs(2, e.check)))
	L.SetGlobal("check_header", L.NewFunction(maxArgs(3, e.checkHeader)))
	L.SetGlobal("check_header_match", L.NewFunction(maxArgs(3, e.checkHeaderMatch)))
	L.SetGlobal("check_no_header", L.NewFunction(maxArgs(2, e.checkNoHeader)))
	L.SetGlobal("check_body", L.NewFunction(maxArgs(2, e.checkBody)))
	L.SetGlobal("check_no_body", L.NewFunction(maxArgs(2, e.checkNoBody)))
	L.SetGlobal("check_auth", L.NewFunction(maxArgs(4, e.checkAuth)))
	L.SetGlobal("fail", L.NewFunction(maxArgs(1, e.fail)))

	vars := L.NewTable()
	for k, v := range e.Vars {
		vars.RawSetString(k, lua.LString(v))
	}
	L.SetGlobal("vars", vars)

	openMessage(L)
	openSDP(L)
	e.openUA(L)
	e.openRTP(L)
}

// IsStop reports whether a Lua error is the one raised after a failure.
func (e *Env) IsStop(err error) bool {
	apiErr, ok := errors.AsType[*lua.ApiError](err)
	return ok && apiErr.Object == e.stop
}

// hangupWait is how long Hangup waits for the SUT's answers, in all.
const hangupWait = time.Second

// Hangup ends the calls the file's UAs left up (see ua.UA.Hangup). The
// runner calls it when the file did not pass, so the SUT keeps no
// half-open call into the next file. The UAs hang up together: when both
// sides of a call are UAs of the file, each answers the other.
func (e *Env) Hangup() {
	if slices.ContainsFunc(e.uaList, func(a *uaObj) bool { return a.sip.HasTrackedCalls() }) {
		e.print("ending the calls left up")
	}
	// Each UA must drain its inbox even if the script saw no call.
	deadline := time.Now().Add(hangupWait)
	var wg sync.WaitGroup
	for _, a := range e.uaList {
		wg.Go(func() { a.sip.Hangup(deadline) })
	}
	wg.Wait()
}

// Close closes every socket and RTP stream of the file.
func (e *Env) Close() {
	for _, a := range e.uaList {
		a.rtp.Close()
		a.sip.Close()
	}
	e.uaList = nil
}

// CallIDs returns the Call-IDs the file's UAs used.
func (e *Env) CallIDs() []string {
	var ids []string
	for _, a := range e.uaList {
		ids = append(ids, a.sip.KnownCallIDs()...)
	}
	return ids
}

// addFailure records a failure at the script line that called the current
// Go function.
func (e *Env) addFailure(L *lua.LState, msg string) Failure {
	f := Failure{Where: strings.TrimSuffix(L.Where(1), ":"), Msg: msg}
	e.Failures = append(e.Failures, f)
	return f
}

// failNow records a failure and ends the file.
func (e *Env) failNow(L *lua.LState, msg string) {
	e.addFailure(L, msg)
	L.Error(e.stop, 0)
}

// interrupted ends the file when the run is cancelled (Ctrl-C or --timeout).
func interrupted(L *lua.LState) {
	L.RaiseError("interrupted")
}

func milliseconds(ms lua.LNumber) time.Duration {
	return time.Duration(float64(ms) * float64(time.Millisecond))
}

// maxArgs wraps fn so that an argument after the first n raises an error,
// as an unknown option does: Lua drops it silently otherwise. n counts the
// object of a method, as Lua's argument numbers do. A trailing nil is
// allowed.
func maxArgs(n int, fn lua.LGFunction) lua.LGFunction {
	return func(L *lua.LState) int {
		for i := n + 1; i <= L.GetTop(); i++ {
			if L.Get(i) != lua.LNil {
				L.ArgError(i, "unexpected argument")
			}
		}
		return fn(L)
	}
}

// checkOptions catches misspelled options before they silently select a default.
// It leaves list entries, such as the statuses of expect, to the caller.
func checkOptions(L *lua.LState, opts *lua.LTable, call string, names ...string) {
	opts.ForEach(func(key, _ lua.LValue) {
		if k, ok := key.(lua.LString); ok && !slices.Contains(names, string(k)) {
			L.RaiseError("%s: unknown option %q", call, string(k))
		}
	})
}

// numberOption accepts Lua numbers and numeric strings from vars.
// Only an omitted option gets the default.
func numberOption(L *lua.LState, opts *lua.LTable, name string, fallback lua.LNumber) lua.LNumber {
	v := opts.RawGetString(name)
	if v == lua.LNil {
		return fallback
	}
	var n float64
	var err error
	if num, ok := v.(lua.LNumber); ok {
		n = float64(num)
	} else {
		n, err = strconv.ParseFloat(strings.TrimSpace(lua.LVAsString(v)), 64)
	}
	if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
		L.RaiseError("%s must be a number, got %q", name, v.String())
	}
	return lua.LNumber(n)
}

// intOption is numberOption for whole numbers: 0.5 is an error, not 0.
func intOption(L *lua.LState, opts *lua.LTable, name string, fallback int) int {
	n := float64(numberOption(L, opts, name, lua.LNumber(fallback)))
	if n != math.Trunc(n) {
		L.RaiseError("%s must be a whole number, got %v", name, n)
	}
	return int(n)
}

// boolOption accepts only booleans. Lua treats the string "false" as true.
func boolOption(L *lua.LState, opts *lua.LTable, name string, fallback bool) bool {
	v := opts.RawGetString(name)
	if v == lua.LNil {
		return fallback
	}
	b, ok := v.(lua.LBool)
	if !ok {
		L.RaiseError("%s must be true or false, got %q", name, v.String())
	}
	return bool(b)
}

func stringOption(L *lua.LState, opts *lua.LTable, name string) string {
	s, _ := lookupStringOption(L, opts, name)
	return s
}

// An empty body or password is different from an omitted one.
func lookupStringOption(L *lua.LState, opts *lua.LTable, name string) (string, bool) {
	v := opts.RawGetString(name)
	if v == lua.LNil {
		return "", false
	}
	s, ok := v.(lua.LString)
	if !ok {
		L.RaiseError("%s must be a string, got %s", name, v.Type())
	}
	return string(s), true
}

// Codec IDs and registration usernames can also be written as numbers.
func stringOrNumberOption(L *lua.LState, opts *lua.LTable, name string) string {
	v := opts.RawGetString(name)
	if v == lua.LNil {
		return ""
	}
	if !lua.LVCanConvToString(v) {
		L.RaiseError("%s must be a string or number, got %s", name, v.Type())
	}
	return v.String()
}

func tableOption(L *lua.LState, opts *lua.LTable, name string) *lua.LTable {
	v := opts.RawGetString(name)
	if v == lua.LNil {
		return nil
	}
	t, ok := v.(*lua.LTable)
	if !ok {
		L.RaiseError("%s must be a table, got %s", name, v.Type())
	}
	return t
}

// sleep(ms)
func (e *Env) sleep(L *lua.LState) int {
	ms := L.CheckNumber(1)
	select {
	case <-time.After(milliseconds(ms)):
	case <-e.ctx.Done():
		interrupted(L)
	}
	return 0
}

// log(...)
func (e *Env) log(L *lua.LState) int {
	parts := make([]string, L.GetTop())
	for i := range parts {
		parts[i] = L.ToStringMeta(L.Get(i + 1)).String()
	}
	e.print(strings.Join(parts, " "))
	return 0
}

// check(cond, msg) records a failure when cond is false, and goes on.
func (e *Env) check(L *lua.LState) int {
	if !lua.LVAsBool(L.Get(1)) {
		e.checkFailed(L, L.OptString(2, "check failed"))
	}
	return 0
}

// checkFailed records and logs the failure of check() or of a check_
// helper (checks.go); the file goes on.
func (e *Env) checkFailed(L *lua.LState, msg string) {
	f := e.addFailure(L, msg)
	e.print(fmt.Sprintf("check failed: %s (%s)", f.Msg, f.Where))
}

// fail(msg) records a failure and ends the file.
func (e *Env) fail(L *lua.LState) int {
	e.failNow(L, L.OptString(1, "fail() called"))
	return 0
}

func (e *Env) print(text string) {
	if e.Log != nil {
		e.Log(text)
	}
}
