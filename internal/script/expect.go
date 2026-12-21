package script

import (
	"fmt"

	lua "github.com/yuin/gopher-lua"

	"siptwin/internal/ua"
)

// A cancelled run interrupts the script without recording a test failure.
func (e *Env) expectFailed(L *lua.LState, msg string) {
	if e.ctx.Err() != nil {
		interrupted(L)
	}
	e.failNow(L, msg)
}

// a:expect(spec) -> the received message, or nil when an optional wait
// times out
func (e *Env) uaExpect(L *lua.LState) int {
	a := checkUA(L, 1)
	spec := parseSpec(L, 2)
	in, err := a.sip.Expect(e.ctx, spec)
	if err != nil {
		e.expectFailed(L, err.Error())
	}
	if in.Msg == nil {
		e.print(fmt.Sprintf("%s  expect %s: timeout after %d ms (optional)", a.sip.Name(), spec, spec.Timeout.Milliseconds()))
		L.Push(lua.LNil)
		return 1
	}
	return pushReceived(L, in)
}

// a:expect_none(ms)
func (e *Env) uaExpectNone(L *lua.LState) int {
	a := checkUA(L, 1)
	ms := L.CheckNumber(2)
	if err := a.sip.ExpectNone(e.ctx, milliseconds(ms)); err != nil {
		e.expectFailed(L, err.Error())
	}
	return 0
}

const specUsage = `expect a method ("INVITE"), a status (200) or a table ({200, 486, method = "INVITE"})`

// parseSpec reads "INVITE", 200 or
// {200, 486, method=, skip=, timeout=, optional=}.
func parseSpec(L *lua.LState, n int) ua.Spec {
	var spec ua.Spec
	t, ok := L.Get(n).(*lua.LTable)
	if !ok {
		t = L.NewTable()
		t.Append(L.Get(n))
	}
	checkOptions(L, t, "expect", "method", "timeout", "optional", "skip")
	spec.Method = stringOption(L, t, "method")
	spec.Timeout = milliseconds(numberOption(L, t, "timeout", 5000))
	spec.Optional = boolOption(L, t, "optional", false)
	if skip := tableOption(L, t, "skip"); skip != nil {
		skip.ForEach(func(_, s lua.LValue) {
			if !lua.LVCanConvToString(s) {
				L.RaiseError("skip entries must be methods or statuses, got %s", s.Type())
			}
			spec.Skip = append(spec.Skip, s.String())
		})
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
