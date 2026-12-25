package script

// The check_ helpers test the headers and body of a message. Like
// check(), a failed test is recorded with the script line, and the file
// goes on.

import (
	"fmt"
	"slices"
	"strings"

	lua "github.com/yuin/gopher-lua"
	"github.com/yuin/gopher-lua/pm"

	"github.com/sipsolutions/siptwin/internal/sip"
)

// check_header(m, name [, text]): the header is present and, with text,
// one of its values contains text.
func (e *Env) checkHeader(L *lua.LState) int {
	m := checkMessage(L, 1).msg
	name := L.CheckString(2)
	text := L.OptString(3, "")
	values := m.Values(name)
	switch {
	case len(values) == 0:
		e.checkFailed(L, fmt.Sprintf("%s: no %s header", m.Summary(), name))
	case !slices.ContainsFunc(values, func(v string) bool { return strings.Contains(v, text) }):
		e.checkFailed(L, fmt.Sprintf("%s: %s %s does not contain %q", m.Summary(), name, quoteAll(values), text))
	}
	return 0
}

// check_header_match(m, name, pattern): one of the header's values
// matches the Lua pattern.
func (e *Env) checkHeaderMatch(L *lua.LState) int {
	m := checkMessage(L, 1).msg
	name := L.CheckString(2)
	pattern := L.CheckString(3)
	if _, err := pm.Find(pattern, nil, 0, 1); err != nil {
		L.RaiseError("check_header_match: pattern %q: %v", pattern, err)
	}
	values := m.Values(name)
	matches := func(v string) bool {
		found, _ := pm.Find(pattern, []byte(v), 0, 1) // the pattern is valid
		return len(found) > 0
	}
	switch {
	case len(values) == 0:
		e.checkFailed(L, fmt.Sprintf("%s: no %s header", m.Summary(), name))
	case !slices.ContainsFunc(values, matches):
		e.checkFailed(L, fmt.Sprintf("%s: %s %s does not match %q", m.Summary(), name, quoteAll(values), pattern))
	}
	return 0
}

// check_no_header(m, name): the header is absent.
func (e *Env) checkNoHeader(L *lua.LState) int {
	m := checkMessage(L, 1).msg
	name := L.CheckString(2)
	if values := m.Values(name); len(values) > 0 {
		e.checkFailed(L, fmt.Sprintf("%s: unexpected %s header %s", m.Summary(), name, quoteAll(values)))
	}
	return 0
}

// check_body(m [, line]): the message has a body and, with line, one of
// the body's lines is line.
func (e *Env) checkBody(L *lua.LState) int {
	m := checkMessage(L, 1).msg
	line := L.OptString(2, "")
	switch {
	case len(m.Body) == 0:
		e.checkFailed(L, m.Summary()+": no body")
	case line != "" && !slices.Contains(bodyLines(m.Body), line):
		e.checkFailed(L, fmt.Sprintf("%s: no body line %q", m.Summary(), line))
	}
	return 0
}

// check_no_body(m [, line]): the message has no body or, with line, none
// of the body's lines is line.
func (e *Env) checkNoBody(L *lua.LState) int {
	m := checkMessage(L, 1).msg
	line := L.OptString(2, "")
	switch {
	case line == "" && len(m.Body) > 0:
		kind := m.Get("Content-Type")
		if kind == "" {
			kind = "no Content-Type"
		}
		e.checkFailed(L, fmt.Sprintf("%s: unexpected body (%s, %d bytes)", m.Summary(), kind, len(m.Body)))
	case line != "" && slices.Contains(bodyLines(m.Body), line):
		e.checkFailed(L, fmt.Sprintf("%s: unexpected body line %q", m.Summary(), line))
	}
	return 0
}

// check_auth(m, challenge, user, password): m has the digest credentials
// of user with password that answer challenge, the 401 or 407 sent for
// it.
func (e *Env) checkAuth(L *lua.LState) int {
	m := checkMessage(L, 1).msg
	challenge := checkMessage(L, 2).msg
	if code := challenge.StatusCode(); code != 401 && code != 407 {
		L.ArgError(2, "check_auth: want the 401 or 407, got "+challenge.Summary())
	}
	if err := sip.Verify(m, challenge, L.CheckString(3), L.CheckString(4)); err != nil {
		e.checkFailed(L, m.Summary()+": "+err.Error())
	}
	return 0
}

// bodyLines splits a body into lines, without their line ends and
// trailing spaces.
func bodyLines(body []byte) []string {
	lines := strings.Split(string(body), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " \t\r")
	}
	return lines
}

// quoteAll quotes each value: "a", "b".
func quoteAll(values []string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = fmt.Sprintf("%q", v)
	}
	return strings.Join(quoted, ", ")
}
