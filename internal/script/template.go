package script

import (
	"errors"
	"strconv"
	"strings"

	lua "github.com/yuin/gopher-lua"

	"siptwin/internal/sip"
)

// renderer expands the {{ expression }} parts of templates for one send,
// render or reply.
//
// A name in an expression is looked up, in order, in:
//  1. the vars table passed to send/render;
//  2. the agent's built-in values (local_ip, branch, ...);
//  3. the script's globals.
//
// Local variables are not visible: pass them in the vars table. (gopher-lua's
// debug information pairs local names with the wrong values once a block
// such as a for loop has ended, so reading the caller's locals is unsafe.)
type renderer struct {
	L      *lua.LState
	env    *Env
	agent  *agentObj
	vars   *lua.LTable // may be nil
	branch string      // made on first use: one render uses one branch
	scope  *lua.LTable // the environment of the expressions
}

func (e *Env) newRenderer(L *lua.LState, a *agentObj, vars *lua.LTable) *renderer {
	r := &renderer{L: L, env: e, agent: a, vars: vars}
	r.scope = L.NewTable()
	meta := L.NewTable()
	meta.RawSetString("__index", L.NewFunction(r.lookup))
	L.SetMetatable(r.scope, meta)
	return r
}

// lookup is the __index of the expression environment.
func (r *renderer) lookup(L *lua.LState) int {
	key := L.CheckString(2)
	if r.vars != nil {
		if v := r.vars.RawGetString(key); v != lua.LNil {
			L.Push(v)
			return 1
		}
	}
	if v := r.builtin(key); v != lua.LNil {
		L.Push(v)
		return 1
	}
	if v := L.GetGlobal(key); v != lua.LNil {
		L.Push(v)
		return 1
	}
	L.RaiseError("'%s' is nil (templates see the vars table, agent values and globals: pass locals as send(tpl, {%s = %s}))", key, key, key)
	return 0
}

func (r *renderer) builtin(key string) lua.LValue {
	a := r.agent.sip
	switch key {
	case "branch":
		if r.branch == "" {
			r.branch = a.NewBranch()
		}
		return lua.LString(r.branch)
	case "remote_ip", "remote_port":
		if !a.Remote().IsValid() {
			r.L.RaiseError("agent %s has no remote (pass -v sut=host:port)", a.Name())
		}
	}
	return agentField(r.L, r.agent, key)
}

// expand replaces every {{ expression }} with its value. The first "}}"
// ends an expression; {{"{{"}} writes a literal "{{".
func (r *renderer) expand(src string) string {
	var out strings.Builder
	for {
		start := strings.Index(src, "{{")
		if start < 0 {
			out.WriteString(src)
			return out.String()
		}
		end := strings.Index(src[start+2:], "}}")
		if end < 0 {
			r.L.RaiseError("template: %q has no closing }}", src[start:min(len(src), start+40)])
		}
		out.WriteString(src[:start])
		out.WriteString(r.eval(src[start+2 : start+2+end]))
		src = src[start+2+end+2:]
	}
}

// eval evaluates one expression. Expressions are compiled once per file.
func (r *renderer) eval(expr string) string {
	L := r.L
	chunk := "{{" + expr + "}}"
	fn := r.env.templates[expr]
	if fn == nil {
		var err error
		fn, err = L.Load(strings.NewReader("return ("+expr+")"), chunk)
		if err != nil {
			L.RaiseError("template %s: %s", chunk, luaErrorText(err, chunk))
		}
		r.env.templates[expr] = fn
	}
	L.SetFEnv(fn, r.scope)
	L.Push(fn)
	if err := L.PCall(0, 1, nil); err != nil {
		if r.env.ctx.Err() != nil {
			interrupted(L)
		}
		L.RaiseError("template %s: %s", chunk, luaErrorText(err, chunk))
	}
	v := L.Get(-1)
	L.Pop(1)
	if v == lua.LNil {
		L.RaiseError("template %s: the value is nil", chunk)
	}
	return L.ToStringMeta(v).String()
}

// luaErrorText returns the message of a Lua error without its position
// inside the one-line expression chunk.
func luaErrorText(err error, chunk string) string {
	text := err.Error()
	if apiErr, ok := errors.AsType[*lua.ApiError](err); ok && apiErr.Object != nil {
		text = apiErr.Object.String()
	}
	return strings.TrimPrefix(text, chunk+":1: ")
}

// message renders a template into a message, applying the formatting
// rules:
//  1. the first empty line of the template separates headers from body;
//  2. header lines end with CRLF, and lines that expand to nothing are
//     removed (for example {{m:route_set()}} without Record-Route);
//  3. one empty line always follows the headers;
//  4. an SDP body gets CRLF line endings; other bodies are kept as written;
//  5. Content-Length is set from the body.
func (r *renderer) message(tpl string) *sip.Message {
	head, body, hasBody := splitTemplate(tpl)
	var lines []string
	for line := range strings.SplitSeq(strings.ReplaceAll(r.expand(head), "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) != "" {
			lines = append(lines, line)
		}
	}
	m, err := sip.ParseText([]byte(strings.Join(lines, "\r\n")))
	if err != nil {
		r.L.RaiseError("template: %v", err)
	}
	if hasBody {
		m.Body = []byte(r.expand(body))
		if m.HasSDP() {
			m.Body = []byte(withCRLF(string(m.Body)))
		}
	}
	m.Set("Content-Length", strconv.Itoa(len(m.Body)))
	return m
}

// splitTemplate splits a template at its first empty line, ignoring empty
// lines at the very start.
func splitTemplate(tpl string) (head, body string, hasBody bool) {
	tpl = strings.TrimLeft(tpl, "\r\n")
	lines := strings.SplitAfter(tpl, "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) == "" && i < len(lines)-1 {
			return strings.Join(lines[:i], ""), strings.Join(lines[i+1:], ""), true
		}
	}
	return tpl, "", false
}
