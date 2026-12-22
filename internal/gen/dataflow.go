package gen

import (
	"slices"
	"strconv"
	"strings"

	"siptwin/internal/sip"
)

// flow is what one UA generated and saw so far. The values it generated
// become built-ins ({{call_id}}, {{tag}}, {{branch}}); the values it saw
// become references to the message that carried them.
type flow struct {
	callID     string           // the Call-ID the UA made up
	tag        string           // the UA's own From tag (UAC) or To tag (UAS)
	branches   map[string]*step // a branch -> the UA's request that first used it
	history    []*step          // the UA's earlier steps, oldest first
	audio      bool             // the UA's latest SDP has a usable G.711 stream
	rtpStarted bool             // the scenario has started the UA's RTP
	authorizes bool             // the UA answers digest challenges with vars.password
}

// received returns the messages the UA received so far, newest first.
func (f *flow) received() []*step {
	var out []*step
	for _, s := range slices.Backward(f.history) {
		if !s.sent {
			out = append(out, s)
		}
	}
	return out
}

// constantHeaders are settings rather than values that flow between
// messages: they stay literal even when a received message has the same
// value.
var constantHeaders = map[string]bool{
	"accept": true, "allow": true, "allow-events": true, "content-disposition": true,
	"content-length": true, "content-type": true, "cseq": true, "expires": true,
	"max-forwards": true, "min-se": true, "privacy": true, "require": true,
	"server": true, "session-expires": true, "supported": true, "user-agent": true,
}

// ref returns a template expression that reads a value of step s, such as
// {{bob_invite:header("To")}}, and marks s as used.
func (s *step) ref(expr string) string {
	s.used = true
	return "{{" + s.name + expr + "}}"
}

// learnRequest records the values a new request of the UA makes up:
// its Call-ID and its From tag.
func learnRequest(s *step) {
	f := s.ua.flow
	m := s.msg.SIP
	if m.ToTag() != "" || f.callID != "" {
		return
	}
	for _, r := range f.received() {
		if r.msg.SIP.CallID() == m.CallID() {
			return // the SUT made up this Call-ID
		}
	}
	f.callID, f.tag = m.CallID(), m.FromTag()
}

// learnResponse records the UA's To tag when it answers as a UAS.
func learnResponse(s *step) {
	f := s.ua.flow
	if f.tag == "" && s.msg.SIP.StatusCode() != 100 {
		f.tag = s.msg.SIP.ToTag()
	}
}

// requestURI writes the Request-URI. In a dialog it is the Contact of the
// message that set the dialog up, unless the URI is the UA's own: the
// ACK of a non-2xx response reuses the INVITE's Request-URI, even when the
// SUT's Contact happens to be the same.
func requestURI(s *step) string {
	m := s.msg.SIP
	uri := m.RequestURI()
	if m.ToTag() != "" && !uaWroteURIFirst(s, uri) {
		for _, r := range s.ua.flow.received() {
			if r.msg.SIP.ContactURI() == uri {
				return r.ref(":contact_uri()")
			}
		}
	}
	return addresses(s, "request-uri", literal(uri))
}

// uaWroteURIFirst reports whether uri first appeared as the
// Request-URI of one of the UA's requests, before any Contact the
// UA received.
func uaWroteURIFirst(s *step, uri string) bool {
	for _, p := range s.ua.flow.history {
		m := p.msg.SIP
		switch {
		case p.sent && m.RequestURI() == uri:
			return true
		case !p.sent && m.ContactURI() == uri:
			return false
		}
	}
	return false
}

// headerValue writes one header value. The rules, first match wins:
//  1. values the UA generated: its Call-ID, branch and tag;
//  2. values taken from a message the UA received, newest first;
//  3. addresses of the UA and the SUT;
//  4. anything else stays literal.
func headerValue(s *step, h sip.Header) string {
	f := s.ua.flow
	canon := sip.CanonicalName(h.Name)
	switch canon {
	case "authorization", "proxy-authorization", "www-authenticate", "proxy-authenticate":
		// Changing a captured URI or realm would invalidate the Digest response.
		return literal(h.Value)
	case "call-id":
		if h.Value == f.callID {
			return "{{call_id}}"
		}
	case "via":
		return via(s, h.Value)
	case "from", "to":
		if v, ok := ownTag(s, canon, h.Value); ok {
			return v
		}
	case "rack":
		if v, ok := rack(s, h.Value); ok {
			return v
		}
	}
	if !constantHeaders[canon] && !uaWroteFirst(s, h.Name, h.Value) {
		if v := findHeader(s, h.Value, sourceNames(canon, h.Name)...); v != "" {
			return v
		}
	}
	return addresses(s, canon, literal(h.Value))
}

// transactionHeaders are the headers every response copies from its
// request (sip.NewResponse): reply() always takes them from the live
// request, never from the capture.
var transactionHeaders = map[string]bool{
	"via": true, "from": true, "to": true, "call-id": true, "cseq": true,
}

// uaWroteFirst reports whether this header value first appeared in a
// message the UA wrote, such as the To of its INVITE repeated in its
// CANCEL: the value is then the UA's own, even if the SUT echoed it
// back since. The headers a response copies from its request (with
// Record-Route) do not count in the UA's responses.
func uaWroteFirst(s *step, name, value string) bool {
	canon := sip.CanonicalName(name)
	for _, p := range s.ua.flow.history {
		m := p.msg.SIP
		if p.sent && !m.IsRequest() && (transactionHeaders[canon] || canon == "record-route") {
			continue
		}
		if m.Get(name) == value {
			return p.sent
		}
	}
	return false
}

// sourceNames are the received headers a value may come from: the header
// of the same name, and for From and To the other one too, because a UAS
// swaps them in its own requests (its To is the INVITE's From).
func sourceNames(canon, name string) []string {
	switch canon {
	case "from":
		return []string{name, "To"}
	case "to":
		return []string{name, "From"}
	}
	return []string{name}
}

// via writes a Via. A new branch becomes {{branch}}; a branch used again,
// as by CANCEL or by the ACK of a non-2xx response, refers to the request
// that first used it.
func via(s *step, value string) string {
	f := s.ua.flow
	text := addresses(s, "via", literal(value))
	branch, _ := sip.HeaderParam(value, "branch")
	if branch == "" || s.msg.SIP.StatusCode() != 0 {
		return text
	}
	expr := "{{branch}}"
	if first, ok := f.branches[branch]; ok {
		expr = first.ref(":branch()")
	} else {
		f.branches[branch] = s
	}
	return sip.WithHeaderParam(text, "branch", expr)
}

// ownTag writes a From or To that carries the UA's own tag, such as
// "{{bob_invite:header("To")}};tag={{tag}}" in a BYE sent by a UAS.
func ownTag(s *step, canon, value string) (string, bool) {
	f := s.ua.flow
	tag, ok := sip.HeaderParam(value, "tag")
	if !ok || f.tag == "" || tag != f.tag {
		return "", false
	}
	base, found := strings.CutSuffix(value, ";tag="+tag)
	if found {
		if v := findHeader(s, base, "To", "From"); v != "" {
			return v + ";tag={{tag}}", true
		}
	}
	text := addresses(s, canon, literal(value))
	return sip.WithHeaderParam(text, "tag", "{{tag}}"), true
}

// findHeader looks for a received header (one of names) whose first value
// is value, newest message first. An empty value is not looked for: Get
// returns "" for a header a message does not have, too.
func findHeader(s *step, value string, names ...string) string {
	if value == "" {
		return ""
	}
	for _, r := range s.ua.flow.received() {
		for _, name := range names {
			if r.msg.SIP.Get(name) == value {
				return r.ref(`:header("` + name + `")`)
			}
		}
	}
	return ""
}

// rack writes RAck ("RSeq CSeq method") from the reliable response it
// acknowledges.
func rack(s *step, value string) (string, bool) {
	fields := strings.Fields(value)
	if len(fields) != 3 {
		return "", false
	}
	for _, r := range s.ua.flow.received() {
		m := r.msg.SIP
		if n, _ := m.CSeq(); m.Get("RSeq") == fields[0] && strconv.Itoa(n) == fields[1] {
			return r.ref(`:header("RSeq")`) + " " + r.ref(".cseq") + " " + fields[2], true
		}
	}
	return "", false
}

// routeLines writes the Route headers of a request: one {{m:route_set()}}
// line when they are the route set of a received message, else the
// lines themselves.
func routeLines(s *step) []string {
	m := s.msg.SIP
	routes := m.Values("Route")
	for _, r := range s.ua.flow.received() {
		if slices.Equal(r.msg.SIP.RouteSet(), routes) {
			return []string{r.ref(":route_set()")}
		}
	}
	var lines []string
	for _, h := range m.Headers {
		if sip.CanonicalName(h.Name) == "route" {
			lines = append(lines, h.Name+": "+addresses(s, "route", literal(h.Value)))
		}
	}
	return lines
}

// addresses replaces the UA's and the SUT's addresses with built-ins:
// ip:port first, then bare IPs. When the UA and the SUT share an IP
// (a capture taken on one host), a bare IP is mapped by field.
func addresses(s *step, field, text string) string {
	local, remote := s.ua.addr, s.ua.remote
	text = replaceToken(text, local.String(), "{{local_ip}}:{{local_port}}")
	text = replaceToken(text, remote.String(), "{{remote_ip}}:{{remote_port}}")
	localIP, remoteIP := local.Addr().String(), remote.Addr().String()
	if localIP != remoteIP {
		text = replaceToken(text, localIP, "{{local_ip}}")
		return replaceToken(text, remoteIP, "{{remote_ip}}")
	}
	switch field {
	case "via", "contact", "sdp":
		return replaceToken(text, localIP, "{{local_ip}}")
	case "request-uri", "to", "route":
		return replaceToken(text, remoteIP, "{{remote_ip}}")
	}
	return text
}

// replaceToken replaces old with repl where old is not part of a longer
// address: "10.0.0.1" must not match inside "10.0.0.10" or "110.0.0.1".
func replaceToken(s, old, repl string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, old)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		end := i + len(old)
		partOfLonger := (i > 0 && isAddressChar(s[i-1])) || (end < len(s) && s[end] >= '0' && s[end] <= '9')
		b.WriteString(s[:i])
		if partOfLonger {
			b.WriteString(old)
		} else {
			b.WriteString(repl)
		}
		s = s[end:]
	}
}

func isAddressChar(c byte) bool {
	return c == '.' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// literal escapes "{{" so captured text is never read as an expression.
func literal(s string) string {
	return strings.ReplaceAll(s, "{{", `{{"{{"}}`)
}

// sdpText writes an SDP the UA sent. It describes where the UA
// receives media, which at run time is the UA's RTP socket: every c=
// becomes {{local_ip}} and the audio port becomes {{rtp_port}}, even when
// the capture shows a separate media server. Other addresses become
// built-ins as in headers.
func sdpText(s *step) string {
	var lines []string
	for line := range strings.SplitSeq(strings.ReplaceAll(string(s.msg.SIP.Body), "\r\n", "\n"), "\n") {
		if line == "" {
			continue
		}
		line = literal(line)
		fields := strings.Fields(line)
		switch {
		case strings.HasPrefix(line, "c="):
			line = "c=IN IP4 {{local_ip}}"
		case len(fields) > 1 && fields[0] == "m=audio" && fields[1] != "0":
			fields[1] = "{{rtp_port}}"
			line = strings.Join(fields, " ")
		}
		lines = append(lines, addresses(s, "sdp", line))
	}
	return strings.Join(lines, "\n") + "\n"
}
