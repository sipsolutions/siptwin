package gen

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"siptwin/internal/capture"
	"siptwin/internal/sip"
)

// Options configures Generate.
type Options struct {
	SUT []string // the SUT's addresses in the capture: "ip:port", or "ip" for any port
	// Replay sets the addresses the scenario uses by default, instead of
	// the capture's: "a" (alice), "sa" (the SUT address alice talks to), or
	// "sut" for every SUT address, to "ip:port". These are the names siptwin
	// run -v overrides.
	Replay map[string]string
	Source string // the capture's file name, for the header comment
}

// minSleep is the smallest gap reproduced with sleep(); shorter gaps are
// processing time.
const minSleep = 50 * time.Millisecond

// defaultTimeout is expect's default; longer waits get an explicit timeout.
const defaultTimeout = 5 * time.Second

// quietEnd is how long each agent checks, at the end of the scenario, that
// the SUT sends nothing more.
const quietEnd = 500 * time.Millisecond

// Generate writes the scenario that plays every endpoint of the capture
// except the SUT.
func Generate(datagrams []capture.Datagram, opts Options) (string, error) {
	sut, err := parseSUT(opts.SUT)
	if err != nil {
		return "", err
	}
	msgs := Extract(datagrams)
	if len(msgs) == 0 {
		return "", errors.New("the capture has no SIP call (no INVITE)")
	}
	agents, steps, skipped, err := buildSteps(msgs, sut)
	if err != nil {
		return "", err
	}
	replay, err := parseReplay(opts.Replay, agents)
	if err != nil {
		return "", err
	}
	g := &generator{
		agents:  agents,
		replay:  replay,
		steps:   steps,
		skipped: skipped,
		start:   steps[0].msg.Time,
		flows:   map[*agentInfo]*flow{},
		used:    map[*step]bool{},
		authBy:  map[*agentInfo]bool{},
	}
	for _, a := range agents {
		g.flows[a] = &flow{branches: map[string]*step{}}
	}
	code := g.generate()
	return g.write(opts.Source, code), nil
}

type generator struct {
	agents  []*agentInfo
	replay  map[string]netip.AddrPort // default addresses set with -v, by name
	steps   []*step
	skipped []int     // frames that do not go to or from the SUT
	start   time.Time // time of the first step
	flows   map[*agentInfo]*flow
	used    map[*step]bool      // steps that later code refers to, so they need a global
	authBy  map[*agentInfo]bool // agents that answer digest challenges with vars.password
}

// stepCode is the Lua for one step.
type stepCode struct {
	before []string // sleep, rtp:stop
	call   string   // the send, reply or expect, without its assignment
	after  []string // rtp:start, rtp:stop
}

// generate writes the code of every step, in capture order. A step only
// sees the steps before it.
func (g *generator) generate() []stepCode {
	codes := make([]stepCode, len(g.steps))
	previous := g.start
	for i, s := range g.steps {
		gap := s.msg.Time.Sub(previous)
		previous = s.msg.Time
		c := &codes[i]
		if s.sent {
			if gap > minSleep {
				c.before = append(c.before, fmt.Sprintf("sleep(%d)", gap.Milliseconds()))
			}
			c.before = append(c.before, g.rtpBefore(s)...)
			c.call = g.sendCode(s)
		} else {
			c.call = g.expectCode(s, gap)
		}
		c.after = g.rtpAfter(s)
		g.flows[s.agent].history = append(g.flows[s.agent].history, s)
	}
	return codes
}

// sendCode writes a message the agent sends: a template for a request, a
// reply() for a response.
func (g *generator) sendCode(s *step) string {
	m := s.msg.SIP
	if m.IsRequest() {
		g.learnRequest(s)
		if code, ok := g.helperCode(s); ok {
			return code
		}
		lines := []string{m.Method() + " " + g.requestURI(s) + " SIP/2.0"}
		if code, ok := g.authorizeCode(s, lines); ok {
			return code
		}
		return s.agent.name + ":send " + longString(g.messageText(s, lines, nil, true))
	}
	g.learnResponse(s)
	if req := g.answeredRequest(s); req != nil {
		return g.replyCode(s, req)
	}
	// No request to answer in the capture: write the whole response.
	return s.agent.name + ":send " + longString(g.messageText(s, []string{literal(m.StartLine)}, nil, true))
}

// replyMakes are the headers reply() writes itself.
var replyMakes = map[string]bool{
	"via": true, "from": true, "to": true, "call-id": true, "cseq": true,
	"record-route": true, "content-length": true, "content-type": true,
}

// replyKeeps returns the headers a reply() must not write itself. reply()
// copies Record-Route from the request; when the agent is a proxy, its
// responses carry its own Record-Route, which must then be written.
func replyKeeps(resp, req *sip.Message) map[string]bool {
	if slices.Equal(resp.Values("Record-Route"), req.Values("Record-Route")) {
		return replyMakes
	}
	keeps := maps.Clone(replyMakes)
	delete(keeps, "record-route")
	return keeps
}

// replyCode writes reply(req, code, {reason, headers, sdp, body}).
func (g *generator) replyCode(s *step, req *step) string {
	m := s.msg.SIP
	code := m.StatusCode()
	var opts []string
	if m.Reason() != sip.ReasonPhrase(code) {
		opts = append(opts, "reason = "+luaQuote(m.Reason()))
	}
	if headers := g.messageText(s, nil, replyKeeps(m, req.msg.SIP), false); headers != "" {
		opts = append(opts, "headers = "+longString(headers))
	}
	switch {
	case m.HasSDP():
		opts = append(opts, "sdp = "+longString(g.sdpText(s)))
	case len(m.Body) > 0:
		opts = append(opts, "body = "+luaQuote(literal(string(m.Body))))
		opts = append(opts, "content_type = "+luaQuote(m.Get("Content-Type")))
	}
	g.used[req] = true
	call := fmt.Sprintf("%s:reply(%s, %d", s.agent.name, req.name, code)
	if len(opts) == 0 {
		return call + ")"
	}
	return call + ", {\n  " + strings.Join(opts, ",\n  ") + ",\n})"
}

// helperCode writes a CANCEL or an ACK as cancel(invite) or ack(invite,
// response) when the helper builds what the capture shows: the same
// Request-URI, and the same values for every header the helper writes.
// Other headers go in the headers option, and an ACK's SDP in the sdp
// option. ok is false otherwise: the message is then written as a
// template, so an unusual CANCEL or ACK is still replayed as captured.
func (g *generator) helperCode(s *step) (code string, ok bool) {
	m := s.msg.SIP
	invite := g.sentInvite(s)
	if invite == nil {
		return "", false
	}
	var built *sip.Message
	args := []string{invite.name}
	switch m.Method() {
	case "CANCEL":
		if len(m.Body) > 0 {
			return "", false
		}
		built = sip.NewCancel(invite.msg.SIP)
	case "ACK":
		resp := g.finalResponse(s)
		if resp == nil || (len(m.Body) > 0 && !m.HasSDP()) {
			return "", false
		}
		built = sip.NewAck(invite.msg.SIP, resp.msg.SIP, m.Branch())
		args = append(args, resp.name)
		g.used[resp] = true
	default:
		return "", false
	}
	if built.RequestURI() != m.RequestURI() {
		return "", false
	}
	makes := map[string]bool{}
	for _, h := range built.Headers {
		makes[sip.CanonicalName(h.Name)] = true
	}
	for name := range makes {
		if !slices.Equal(m.Values(name), built.Values(name)) {
			return "", false
		}
	}
	g.used[invite] = true

	var opts []string
	if m.HasSDP() {
		makes["content-type"] = true // the sdp option sets it
	}
	if headers := g.messageText(s, nil, makes, false); headers != "" {
		opts = append(opts, "headers = "+longString(headers))
	}
	if m.HasSDP() {
		opts = append(opts, "sdp = "+longString(g.sdpText(s)))
	}
	call := fmt.Sprintf("%s:%s(%s", s.agent.name, strings.ToLower(m.Method()), strings.Join(args, ", "))
	if len(opts) == 0 {
		return call + ")", true
	}
	return call + ", {\n  " + strings.Join(opts, ",\n  ") + ",\n})", true
}

// authorizeCode writes a request whose credentials answer a 401 or 407
// the agent received: the template without them, then authorize(), which
// computes them at run time from vars.password. ok is false when the
// request has no credentials, is an ACK or a CANCEL (never challenged), or
// when no received challenge has the credentials' realm: the credentials
// are then written as captured.
func (g *generator) authorizeCode(s *step, start []string) (code string, ok bool) {
	m := s.msg.SIP
	if m.Method() == "ACK" || m.Method() == "CANCEL" {
		return "", false
	}
	header, status, challengeHeader := "Proxy-Authorization", 407, "Proxy-Authenticate"
	if m.Get(header) == "" {
		header, status, challengeHeader = "Authorization", 401, "WWW-Authenticate"
	}
	if m.Get(header) == "" {
		return "", false
	}
	_, creds := sip.DigestParams(m.Get(header))
	challenge := g.challenge(s, status, challengeHeader, creds["realm"])
	if challenge == nil {
		return "", false
	}
	g.used[s], g.used[challenge], g.authBy[s.agent] = true, true, true
	text := g.messageText(s, start, map[string]bool{sip.CanonicalName(header): true}, true)
	a := s.agent.name
	return fmt.Sprintf("%s:render %s\n%s:authorize(%s, %s, vars.password)\n%s:send(%s)",
		a, longString(text), s.name, challenge.name, luaQuote(creds["username"]), a, s.name), true
}

// challenge returns the newest response with this status (401 or 407)
// the agent received whose challenge header has this realm, or nil.
func (g *generator) challenge(s *step, status int, header, realm string) *step {
	for _, r := range g.flows[s.agent].received() {
		if r.msg.SIP.StatusCode() != status {
			continue
		}
		for _, v := range r.msg.SIP.Values(header) {
			if _, params := sip.DigestParams(v); params["realm"] == realm {
				return r
			}
		}
	}
	return nil
}

// sentInvite returns the agent's INVITE that the CANCEL or ACK of step s
// refers to: the same Call-ID and CSeq number.
func (g *generator) sentInvite(s *step) *step {
	n, _ := s.msg.SIP.CSeq()
	for _, p := range slices.Backward(g.flows[s.agent].history) {
		m := p.msg.SIP
		if pn, _ := m.CSeq(); p.sent && m.Method() == "INVITE" && m.CallID() == s.msg.SIP.CallID() && pn == n {
			return p
		}
	}
	return nil
}

// finalResponse returns the last final response the agent received to the
// INVITE that the ACK of step s acknowledges.
func (g *generator) finalResponse(s *step) *step {
	n, _ := s.msg.SIP.CSeq()
	for _, r := range g.flows[s.agent].received() {
		m := r.msg.SIP
		if rn, method := m.CSeq(); m.CallID() == s.msg.SIP.CallID() && rn == n && method == "INVITE" && m.StatusCode() >= 200 {
			return r
		}
	}
	return nil
}

// messageText writes the lines after start (the start line, if any): every
// header except Content-Length and the skipped ones, then the body when
// withBody is true. It returns "" when there is nothing to write.
func (g *generator) messageText(s *step, start []string, skip map[string]bool, withBody bool) string {
	m := s.msg.SIP
	lines := start
	routesDone := false
	for _, h := range m.Headers {
		canon := sip.CanonicalName(h.Name)
		switch {
		case canon == "content-length" || skip[canon]:
		case canon == "route":
			if !routesDone {
				lines = append(lines, g.routes(s)...)
				routesDone = true
			}
		default:
			lines = append(lines, h.Name+": "+g.headerValue(s, h))
		}
	}
	if len(lines) == 0 {
		return ""
	}
	text := strings.Join(lines, "\n") + "\n"
	if !withBody || len(m.Body) == 0 {
		return text
	}
	if m.HasSDP() {
		return text + "\n" + g.sdpText(s)
	}
	// Other bodies keep their exact bytes: a quoted Lua string, with no
	// line break after it.
	return text + "\n{{" + luaQuote(string(m.Body)) + "}}"
}

// expectCode writes expect("METHOD") or expect { status, method = ... }.
func (g *generator) expectCode(s *step, gap time.Duration) string {
	m := s.msg.SIP
	var spec []string
	if m.IsRequest() {
		spec = append(spec, luaQuote(m.Method()))
	} else {
		_, method := m.CSeq()
		spec = append(spec, strconv.Itoa(m.StatusCode()), "method = "+luaQuote(method))
	}
	if timeout := 2 * gap; timeout > defaultTimeout {
		spec = append(spec, fmt.Sprintf("timeout = %d", timeout.Milliseconds()))
	}
	if len(spec) == 1 {
		return fmt.Sprintf("%s:expect(%s)", s.agent.name, spec[0])
	}
	return fmt.Sprintf("%s:expect { %s }", s.agent.name, strings.Join(spec, ", "))
}

// write assembles the scenario.
func (g *generator) write(source string, codes []stepCode) string {
	var b strings.Builder
	fmt.Fprintf(&b, "-- generated by siptwin gen from %s\n--\n", source)
	fmt.Fprintf(&b, "-- %-6s %-21s %-21s %s\n", "agent", "address in capture", "SUT in capture", "override with")
	for _, a := range g.agents {
		fmt.Fprintf(&b, "-- %-6s %-21s %-21s -v %s=ip:port -v %s=ip:port\n", a.name, a.addr, a.remote, bindVar(a.name), sutVar(a.name))
	}
	if len(g.replay) > 0 {
		var set []string
		for _, name := range slices.Sorted(maps.Keys(g.replay)) {
			set = append(set, name+"="+g.replay[name].String())
		}
		fmt.Fprintf(&b, "--\n-- Replay addresses (siptwin gen -v): %s\n", strings.Join(set, " "))
	}
	for _, a := range g.agents {
		if g.authBy[a] {
			fmt.Fprintf(&b, "--\n-- %s answers digest challenges: pass -v password=...\n", a.name)
		}
	}
	if len(g.skipped) > 0 {
		frames := make([]string, len(g.skipped))
		for i, f := range g.skipped {
			frames[i] = strconv.Itoa(f)
		}
		fmt.Fprintf(&b, "--\n-- Skipped frames that do not go to or from the SUT: %s\n", strings.Join(frames, ", "))
	}
	b.WriteString("--\n-- The SUT must send each leg to its agent's address.\n")
	b.WriteString("-- Sleeps reproduce the capture, which must come from a single capture point.\n\n")
	for _, a := range g.agents {
		bind, remote := g.defaults(a)
		fmt.Fprintf(&b, "local %s = agent { name = %s, bind = vars.%s or %s,\n", a.name, luaQuote(a.name), bindVar(a.name), luaQuote(bind.String()))
		indent := strings.Repeat(" ", len("local  = agent { ")+len(a.name)) // under "name ="
		fmt.Fprintf(&b, "%sremote = vars.%s or vars.sut or %s }\n", indent, sutVar(a.name), luaQuote(remote.String()))
	}
	for i, s := range g.steps {
		from, to := "sut", s.agent.name
		if s.sent {
			from, to = to, from
		}
		fmt.Fprintf(&b, "\n-- #%d %s %s -> %s  %s\n", s.msg.Frame, offset(s.msg.Time.Sub(g.start)), from, to, s.msg.SIP.Summary())
		c := codes[i]
		for _, line := range c.before {
			b.WriteString(line + "\n")
		}
		if g.used[s] {
			b.WriteString(s.name + " = ")
		}
		b.WriteString(c.call + "\n")
		for _, line := range c.after {
			b.WriteString(line + "\n")
		}
	}
	b.WriteString("\n-- nothing more from the SUT\n")
	for _, a := range g.agents {
		fmt.Fprintf(&b, "%s:expect_none(%d)\n", a.name, quietEnd.Milliseconds())
	}
	return b.String()
}

// defaults returns the addresses agent a uses when siptwin run gets no -v:
// those set with siptwin gen -v, else the capture's.
func (g *generator) defaults(a *agentInfo) (bind, remote netip.AddrPort) {
	bind, remote = a.addr, a.remote
	if ap, ok := g.replay[bindVar(a.name)]; ok {
		bind = ap
	}
	if ap, ok := g.replay["sut"]; ok {
		remote = ap
	}
	if ap, ok := g.replay[sutVar(a.name)]; ok {
		remote = ap
	}
	return bind, remote
}

// offset formats a time offset as "+1.234s".
func offset(d time.Duration) string {
	return fmt.Sprintf("+%d.%03ds", d/time.Second, d%time.Second/time.Millisecond)
}

// longString writes text as a Lua long string, choosing a bracket level
// ([[ ]], [=[ ]=], ...) that the text does not contain.
func longString(text string) string {
	level := ""
	for {
		closing := "]" + level + "]"
		if strings.Index(text+closing, closing) == len(text) {
			return "[" + level + "[\n" + text + closing
		}
		level += "="
	}
}

// luaQuote writes s as a quoted Lua string. Braces are escaped too, so the
// string can sit inside a {{ }} template expression.
func luaQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := range len(s) {
		switch c := s[i]; {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c == '\n':
			b.WriteString(`\n`)
		case c == '\r':
			b.WriteString(`\r`)
		case c == '\t':
			b.WriteString(`\t`)
		case c < 0x20 || c >= 0x7f || c == '{' || c == '}':
			fmt.Fprintf(&b, "\\%03d", c)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}
