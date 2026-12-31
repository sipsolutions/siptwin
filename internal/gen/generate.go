package gen

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sipsolutions/siptwin/internal/capture"
	"github.com/sipsolutions/siptwin/internal/sip"
)

// Options configures Generate.
type Options struct {
	SUT    []string // the SUT's addresses in the capture: "ip:port", or "ip" for any port
	Source string   // the capture's file name, for the header comment
	Media  string   // the scenario's base name, "call" for call_A_rtp.pcap beside it; "" sends silence
}

// minSleep is the smallest gap reproduced with sleep(); shorter gaps are
// processing time.
const minSleep = 50 * time.Millisecond

// defaultTimeout is expect's default; longer waits get an explicit timeout.
const defaultTimeout = 5 * time.Second

// quietEnd is how long the first UA waits, at the end of the scenario,
// for the SUT to send nothing more. The other UAs then check what reached
// them meanwhile, without waiting again: expect_none(0) still sees queued
// messages.
const quietEnd = 500 * time.Millisecond

// Generate writes the scenario that plays every endpoint of the capture
// except the SUT. With opts.Media, it also returns the media files the
// scenario sends: by name, the datagrams to write beside it.
func Generate(datagrams []capture.Datagram, opts Options) (string, map[string][]capture.Datagram, error) {
	sut, err := parseSUT(opts.SUT)
	if err != nil {
		return "", nil, err
	}
	msgs := Extract(datagrams)
	if len(msgs) == 0 {
		return "", nil, errors.New("the capture has no SIP call (no INVITE)")
	}
	uaList, steps, skipped, err := buildSteps(msgs, sut)
	if err != nil {
		return "", nil, err
	}
	collectRTP(datagrams, steps)
	for _, a := range uaList {
		if opts.Media != "" && len(a.rtp) > 0 {
			a.media = fmt.Sprintf("%s_%s_rtp.pcap", opts.Media, a.name)
		}
	}
	g := &generator{
		uaList:  uaList,
		steps:   steps,
		skipped: skipped,
		start:   steps[0].msg.Time,
	}
	code := g.generate()
	files := map[string][]capture.Datagram{}
	for _, a := range uaList {
		if a.media != "" && !a.flow.firstStart.IsZero() {
			files[a.media] = a.rtp
		} else {
			a.media = ""
		}
	}
	return g.write(opts.Source, code), files, nil
}

type generator struct {
	uaList  []*uaInfo
	steps   []*step
	skipped []int     // frames that do not go to or from the SUT
	start   time.Time // time of the first step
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
		match(s)
		gap := s.msg.Time.Sub(previous)
		previous = s.msg.Time
		c := &codes[i]
		if s.sent {
			if gap > minSleep {
				c.before = append(c.before, fmt.Sprintf("sleep(%d)", gap.Milliseconds()))
			}
			if endsCall(s) {
				c.before = append(c.before, rtpStop(s)...)
			}
			c.call = sendCode(s)
		} else {
			c.call = expectCode(s, gap)
		}
		c.after = rtpAfter(s)
		s.ua.flow.history = append(s.ua.flow.history, s)
	}
	return codes
}

// sendCode writes a message the UA sends: a template for a request, a
// reply() for a response.
func sendCode(s *step) string {
	m := s.msg.SIP
	if m.IsRequest() {
		learnRequest(s)
		if code, ok := helperCode(s); ok {
			return code
		}
		start := m.Method() + " " + requestURI(s) + " SIP/2.0"
		if code, ok := authorizeCode(s, start); ok {
			return code
		}
		return s.ua.name + ":send " + longString(messageText(s, start, nil))
	}
	learnResponse(s)
	if s.request != nil {
		return replyCode(s, s.request)
	}
	// No request to answer in the capture: write the whole response.
	return s.ua.name + ":send " + longString(messageText(s, literal(m.StartLine), nil))
}

// replyCode writes reply(req, code, {reason, headers, remove, sdp, body}).
func replyCode(s *step, req *step) string {
	m := s.msg.SIP
	code := m.StatusCode()
	var opts []string
	if m.Reason() != sip.ReasonPhrase(code) {
		opts = append(opts, "reason = "+luaQuote(m.Reason()))
	}

	// Build what reply() sends by default, then write only what the
	// capture changes (headers) or omits (remove) among the headers it
	// may change: Record-Route and Contact. The sdp and body options set
	// Content-Type.
	built := sip.NewReply(req.msg.SIP, code, "", s.ua.flow.tag, "sip:"+s.ua.addr.String())
	skip := maps.Clone(transactionHeaders)
	skip["content-length"], skip["content-type"] = true, true
	compared := map[string]bool{}
	var remove []string
	for _, h := range built.Headers {
		canon := sip.CanonicalName(h.Name)
		if skip[canon] || compared[canon] {
			continue
		}
		compared[canon] = true
		captured := m.Values(canon)
		if slices.Equal(captured, built.Values(canon)) {
			skip[canon] = true
		} else if len(captured) == 0 {
			remove = append(remove, luaQuote(h.Name))
		}
	}
	if headers := headerText(s, skip, nil); headers != "" {
		opts = append(opts, "headers = "+longString(headers))
	}
	if len(remove) > 0 {
		opts = append(opts, "remove = { "+strings.Join(remove, ", ")+" }")
	}
	switch {
	case m.HasSDP():
		opts = append(opts, "sdp = "+longString(sdpText(s)))
	case len(m.Body) > 0:
		opts = append(opts, "body = "+luaQuote(literal(string(m.Body))))
		opts = append(opts, "content_type = "+luaQuote(m.Get("Content-Type")))
	}
	req.used = true
	call := fmt.Sprintf("%s:reply(%s, %d", s.ua.name, req.name, code)
	return withOptions(call, opts)
}

// helperCode writes a CANCEL or an ACK as cancel(invite) or ack(invite,
// response) when the helper builds what the capture shows: the same
// Request-URI, and the same values for every header the helper writes.
// Other headers go in the headers option, and an ACK's SDP in the sdp
// option. ok is false otherwise: the message is then written as a
// template, so an unusual CANCEL or ACK is still replayed as captured.
func helperCode(s *step) (code string, ok bool) {
	m := s.msg.SIP
	method := m.Method()
	if method != "ACK" && method != "CANCEL" {
		return "", false
	}
	invite := s.request
	if invite == nil || invite.msg.SIP.Method() != "INVITE" {
		return "", false
	}

	var built *sip.Message
	resp := s.response
	if method == "CANCEL" {
		if len(m.Body) > 0 {
			return "", false
		}
		built = sip.NewCancel(invite.msg.SIP)
	} else {
		if len(m.Body) > 0 && !m.HasSDP() {
			return "", false
		}
		var routes []string
		if invite.msg.SIP.ToTag() != "" && resp.msg.SIP.StatusCode() < 300 {
			routes = dialogRoutes(s)
		}
		built = sip.NewAck(invite.msg.SIP, resp.msg.SIP, m.Branch(), routes)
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

	invite.used = true
	args := invite.name
	if resp != nil {
		resp.used = true
		args += ", " + resp.name
	}

	var opts []string
	if m.HasSDP() {
		makes["content-type"] = true // the sdp option sets it
	}
	if headers := headerText(s, makes, nil); headers != "" {
		opts = append(opts, "headers = "+longString(headers))
	}
	if m.HasSDP() {
		opts = append(opts, "sdp = "+longString(sdpText(s)))
	}
	call := fmt.Sprintf("%s:%s(%s", s.ua.name, strings.ToLower(method), args)
	return withOptions(call, opts), true
}

func withOptions(call string, opts []string) string {
	if len(opts) == 0 {
		return call + ")"
	}
	return call + ", {\n  " + strings.Join(opts, ",\n  ") + ",\n})"
}

// credentialStatus gives, for each credentials header, the status of the
// challenge it answers.
var credentialStatus = map[string]int{"authorization": 401, "proxy-authorization": 407}

// authorizeCode writes a request whose credentials answer a 401 or 407
// the UA received: the template without them, then one authorize() per
// regenerated line, which computes it at run time from vars.password. A
// line is regenerated when a received challenge is answered for its realm
// and no other line of that header has the realm. Other lines stay in the
// template as captured. ok is false when no line is regenerated, and for
// an ACK or a CANCEL, which are never challenged.
func authorizeCode(s *step, start string) (code string, ok bool) {
	m := s.msg.SIP
	if m.Method() == "ACK" || m.Method() == "CANCEL" {
		return "", false
	}
	var drop []int
	var calls []string
	for i, h := range m.Headers {
		status, ok := credentialStatus[sip.CanonicalName(h.Name)]
		if !ok {
			continue
		}
		realm, ok := sip.CredentialsRealm(h.Value)
		if !ok {
			continue
		}
		challenge := findChallenge(s, status, realm)
		if challenge == nil || hasOtherCredentials(m, i, realm) {
			continue
		}
		challenge.used = true
		drop = append(drop, i)
		_, creds := sip.DigestParams(h.Value)
		calls = append(calls, fmt.Sprintf("%s:authorize(%s, %s, vars.password)",
			s.name, challenge.name, luaQuote(creds["username"])))
	}
	if len(drop) == 0 {
		return "", false
	}
	s.used, s.ua.flow.authorizes = true, true
	a := s.ua.name
	return fmt.Sprintf("%s:render %s\n%s\n%s:send(%s)",
		a, longString(messageText(s, start, drop)), strings.Join(calls, "\n"), a, s.name), true
}

// hasOtherCredentials reports whether authorize() would also replace
// another Digest header for this realm. In that case keep both literally.
func hasOtherCredentials(m *sip.Message, index int, realm string) bool {
	name := sip.CanonicalName(m.Headers[index].Name)
	for i, h := range m.Headers {
		if i == index || sip.CanonicalName(h.Name) != name {
			continue
		}
		if other, ok := sip.CredentialsRealm(h.Value); ok && other == realm {
			return true
		}
	}
	return false
}

// findChallenge returns the newest received response with this status
// for which authorize() would use realm, or nil if none matches.
func findChallenge(s *step, status int, realm string) *step {
	for r := range s.ua.flow.received() {
		if r.msg.SIP.StatusCode() != status {
			continue
		}
		if got, ok := sip.AuthorizedRealm(r.msg.SIP); ok && got == realm {
			return r
		}
	}
	return nil
}

// headerText writes headers except Content-Length, those in skip and
// those at the indexes in drop.
func headerText(s *step, skip map[string]bool, drop []int) string {
	m := s.msg.SIP
	var lines []string
	routesDone := false
	for i, h := range m.Headers {
		canon := sip.CanonicalName(h.Name)
		switch {
		case canon == "content-length" || skip[canon] || slices.Contains(drop, i):
			continue
		case canon == "route":
			if !routesDone {
				lines = append(lines, routeLines(s)...)
				routesDone = true
			}
		default:
			lines = append(lines, h.Name+": "+headerValue(s, h))
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

// messageText writes a complete message template, without the headers
// that headerText leaves out.
func messageText(s *step, start string, drop []int) string {
	m := s.msg.SIP
	text := start + "\n" + headerText(s, nil, drop)
	if len(m.Body) == 0 {
		return text
	}
	if m.HasSDP() {
		return text + "\n" + sdpText(s)
	}
	// Other bodies keep their exact bytes: a quoted Lua string, with no
	// line break after it.
	return text + "\n{{" + luaQuote(string(m.Body)) + "}}"
}

// expectCode writes expect("METHOD") or expect { status, method = ... }.
func expectCode(s *step, gap time.Duration) string {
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
		return fmt.Sprintf("%s:expect(%s)", s.ua.name, spec[0])
	}
	return fmt.Sprintf("%s:expect { %s }", s.ua.name, strings.Join(spec, ", "))
}

// write assembles the scenario.
func (g *generator) write(source string, codes []stepCode) string {
	var b strings.Builder
	fmt.Fprintf(&b, "-- generated by siptwin gen from %s\n--\n", source)
	fmt.Fprintf(&b, "-- %-6s %-21s %-21s %s\n", "UA", "address in capture", "SUT in capture", "override with")
	for _, a := range g.uaList {
		fmt.Fprintf(&b, "-- %-6s %-21s %-21s -v %s=ip:port -v %s=ip:port\n", a.name, a.addr, a.remote, bindVar(a.name), sutVar(a.name))
	}
	for _, a := range g.uaList {
		if a.flow.authorizes {
			fmt.Fprintf(&b, "--\n-- %s answers digest challenges: pass -v password=...\n", a.name)
		}
	}
	for _, a := range g.uaList {
		if a.media != "" {
			fmt.Fprintf(&b, "--\n-- %s sends %s beside this file: the RTP it sent in the\n"+
				"-- capture, as it was and at its times.\n", a.name, a.media)
		}
	}
	if len(g.skipped) > 0 {
		frames := make([]string, len(g.skipped))
		for i, f := range g.skipped {
			frames[i] = strconv.Itoa(f)
		}
		fmt.Fprintf(&b, "--\n-- Skipped frames that do not go to or from the SUT: %s\n", strings.Join(frames, ", "))
	}
	b.WriteString("--\n-- The SUT must send each leg to its UA's address.\n")
	b.WriteString("-- Sleeps reproduce the capture, which must come from a single capture point.\n\n")
	for _, a := range g.uaList {
		fmt.Fprintf(&b, "local %s = ua { name = %s, bind = vars.%s or %s,\n", a.name, luaQuote(a.name), bindVar(a.name), luaQuote(a.addr.String()))
		indent := strings.Repeat(" ", len("local  = ua { ")+len(a.name)) // under "name ="
		fmt.Fprintf(&b, "%sremote = vars.%s or vars.sut or %s }\n", indent, sutVar(a.name), luaQuote(a.remote.String()))
	}
	for i, s := range g.steps {
		from, to := "sut", s.ua.name
		if s.sent {
			from, to = to, from
		}
		fmt.Fprintf(&b, "\n-- #%d %s %s -> %s  %s\n", s.msg.Frame, offset(s.msg.Time.Sub(g.start)), from, to, s.msg.SIP.Summary())
		c := codes[i]
		for _, line := range c.before {
			b.WriteString(line + "\n")
		}
		if s.used {
			b.WriteString(s.name + " = ")
		}
		b.WriteString(c.call + "\n")
		for _, line := range c.after {
			b.WriteString(line + "\n")
		}
	}
	b.WriteString("\n-- nothing more from the SUT")
	if len(g.uaList) > 1 {
		fmt.Fprintf(&b, ": %s waits, the others check what came meanwhile", g.uaList[0].name)
	}
	b.WriteString("\n")
	for i, a := range g.uaList {
		ms := int64(0)
		if i == 0 {
			ms = quietEnd.Milliseconds()
		}
		fmt.Fprintf(&b, "%s:expect_none(%d)\n", a.name, ms)
	}
	return b.String()
}

// offset formats a time offset as "+1.234s".
func offset(d time.Duration) string {
	return fmt.Sprintf("+%d.%03ds", d/time.Second, d%time.Second/time.Millisecond)
}

// longString writes text as a Lua long string, choosing a bracket level
// ([[ ]], [=[ ]=], ...) whose closing bracket first occurs where it is
// appended. Searching text plus the bracket also catches a text that
// ends like the bracket starts: "a]" with "]]" reads "a]]]", which Lua
// closes one character early.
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
