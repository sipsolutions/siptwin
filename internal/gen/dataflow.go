package gen

import (
	"iter"
	"slices"
	"strings"
	"time"

	"github.com/sipsolutions/siptwin/internal/sip"
)

// flow is what one UA generated and saw so far. The values it generated
// become built-ins ({{call_id}}, {{tag}}, {{branch}}); the values it saw
// become references to the message that carried them.
type flow struct {
	callID     string           // the Call-ID the UA made up
	tag        string           // the UA's own From tag (UAC) or To tag (UAS)
	branches   map[string]*step // a branch -> the UA's request that first used it
	history    []*step          // the UA's earlier steps, oldest first
	rtpStarted bool             // the scenario has started the UA's RTP
	firstStart time.Time        // the capture time of the UA's first rtp:start
	authorizes bool             // the UA answers digest challenges with vars.password
}

// received yields the messages the UA received so far, newest first.
func (f *flow) received() iter.Seq[*step] {
	return func(yield func(*step) bool) {
		for _, s := range slices.Backward(f.history) {
			if !s.sent && !yield(s) {
				return
			}
		}
	}
}

// ref returns a template expression that reads a value of step s, such as
// {{B_invite:header("To")}}, and marks s as used.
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
	for r := range f.received() {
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

// requestURI follows the INVITE transaction for CANCEL and failure ACK.
// A dialog request can use the live Contact even when the captured Contact
// happened to be the original INVITE's Request-URI.
func requestURI(s *step) string {
	m := s.msg.SIP
	uri := m.RequestURI()
	if m.Method() == "CANCEL" || (m.Method() == "ACK" && s.response != nil && s.response.msg.SIP.StatusCode() >= 300) {
		if s.request != nil && s.request.msg.SIP.RequestURI() == uri {
			return s.request.ref(".uri")
		}
	} else if m.ToTag() != "" {
		for r := range s.ua.flow.received() {
			if peer := r.msg.SIP; peer.StatusCode() < 300 && inDialog(m, peer) && peer.ContactURI() == uri {
				return r.ref(":contact_uri()")
			}
		}
	}
	return addresses(s, "request-uri", literal(uri))
}

// inDialog matches an outgoing request to a message from the same peer.
// The initial incoming INVITE has no local tag yet.
func inDialog(req, peer *sip.Message) bool {
	if req.CallID() != peer.CallID() {
		return false
	}
	if peer.IsRequest() {
		return req.ToTag() == peer.FromTag() && (peer.ToTag() == "" || req.FromTag() == peer.ToTag())
	}
	return req.FromTag() == peer.FromTag() && req.ToTag() == peer.ToTag()
}

// headerValue follows SIP identifiers and extension headers echoed in
// replies. Identical settings in unrelated messages stay independent.
func headerValue(s *step, h sip.Header) string {
	f := s.ua.flow
	canon := sip.CanonicalName(h.Name)
	switch canon {
	case "authorization", "proxy-authorization", "www-authenticate", "proxy-authenticate":
		return literal(h.Value)
	case "call-id":
		if h.Value == f.callID {
			return "{{call_id}}"
		}
		if v := findHeader(s, h.Value, "Call-ID"); v != "" {
			return v
		}
	case "via":
		return via(s, h.Value)
	case "from", "to":
		if v, ok := ownTag(s, canon, h.Value); ok {
			return v
		}
		if _, tagged := sip.HeaderParam(h.Value, "tag"); tagged {
			if v := findHeader(s, h.Value, "From", "To"); v != "" {
				return v
			}
		}
	case "rack":
		if r := s.response; r != nil && s.msg.SIP.Method() == "PRACK" && h.Value == s.msg.SIP.Get("RAck") {
			return r.ref(`:header("RSeq")`) + " " + r.ref(".cseq") + " INVITE"
		}
	default:
		if req := s.request; !s.msg.SIP.IsRequest() && req != nil && strings.HasPrefix(canon, "x-") &&
			h.Value != "" && req.msg.SIP.Get(canon) == h.Value {
			return req.ref(":header(" + luaQuote(h.Name) + ")")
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
// "{{B_invite:header("To")}};tag={{tag}}" in a BYE sent by a UAS.
func ownTag(s *step, canon, value string) (string, bool) {
	f := s.ua.flow
	tag, ok := sip.HeaderParam(value, "tag")
	if !ok || f.tag == "" || tag != f.tag {
		return "", false
	}
	base, found := strings.CutSuffix(value, ";tag="+tag)
	if found && f.callID != s.msg.SIP.CallID() {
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
	for r := range s.ua.flow.received() {
		if r.msg.SIP.CallID() != s.msg.SIP.CallID() {
			continue
		}
		for _, name := range names {
			if r.msg.SIP.Get(name) == value {
				return r.ref(`:header("` + name + `")`)
			}
		}
	}
	return ""
}

// dialogRoutes returns the route set from the initial INVITE exchange.
func dialogRoutes(s *step) []string {
	for r := range s.ua.flow.received() {
		m := r.msg.SIP
		if !inDialog(s.msg.SIP, m) {
			continue
		}
		if m.Method() == "INVITE" && m.ToTag() == "" {
			return m.RouteSet()
		}
		if r.request != nil && r.request.msg.SIP.Method() == "INVITE" && r.request.msg.SIP.ToTag() == "" &&
			m.StatusCode() >= 200 && m.StatusCode() < 300 {
			return m.RouteSet()
		}
	}
	return nil
}

// routeLines writes the Route headers of a request: one {{m:route_set()}}
// line when they are the route set of a received message, else the
// lines themselves.
func routeLines(s *step) []string {
	m := s.msg.SIP
	routes := m.Values("Route")
	for r := range s.ua.flow.received() {
		if inDialog(m, r.msg.SIP) && slices.Equal(r.msg.SIP.RouteSet(), routes) {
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
