package sip

import (
	"slices"
	"strconv"
	"strings"
)

// compactNames maps compact header names (RFC 3261 section 7.3.3 and later RFCs)
// to their long form.
var compactNames = map[string]string{
	"a": "accept-contact",
	"b": "referred-by",
	"c": "content-type",
	"e": "content-encoding",
	"f": "from",
	"i": "call-id",
	"j": "reject-contact",
	"k": "supported",
	"l": "content-length",
	"m": "contact",
	"o": "event",
	"r": "refer-to",
	"s": "subject",
	"t": "to",
	"u": "allow-events",
	"v": "via",
	"x": "session-expires",
}

// multiValue lists the headers whose values may be joined with commas on
// one line, and are then counted as separate values.
var multiValue = map[string]bool{
	"via":          true,
	"route":        true,
	"record-route": true,
	"contact":      true,
}

// CanonicalName returns the lower-case long form of a header name:
// "v", "Via" and "VIA" all give "via".
func CanonicalName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if long, ok := compactNames[n]; ok {
		return long
	}
	return n
}

// Values returns every value of a header, in message order.
// For Via, Route, Record-Route and Contact, comma-separated values on one
// line are separate values.
func (m *Message) Values(name string) []string {
	canon := CanonicalName(name)
	var out []string
	for _, h := range m.Headers {
		if CanonicalName(h.Name) != canon {
			continue
		}
		if multiValue[canon] {
			out = append(out, splitValues(h.Value)...)
		} else {
			out = append(out, h.Value)
		}
	}
	return out
}

// Get returns the first value of a header, or "" when it is absent.
func (m *Message) Get(name string) string {
	values := m.Values(name)
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

// Lines returns the header lines with that name, as they are written.
func (m *Message) Lines(name string) []string {
	canon := CanonicalName(name)
	var out []string
	for _, h := range m.Headers {
		if CanonicalName(h.Name) == canon {
			out = append(out, h.String())
		}
	}
	return out
}

// Set replaces the first header with that name, keeping its position and
// spelling, and removes the others. When there is none it appends one.
func (m *Message) Set(name, value string) {
	m.setMatching(name, value, nil)
}

// setMatching applies Set only to values that match. A nil predicate
// selects every value of the named header.
func (m *Message) setMatching(name, value string, match func(string) bool) {
	canon := CanonicalName(name)
	replaced := false
	headers := m.Headers[:0]
	for _, h := range m.Headers {
		if CanonicalName(h.Name) != canon || (match != nil && !match(h.Value)) {
			headers = append(headers, h)
			continue
		}
		if !replaced {
			headers = append(headers, Header{Name: h.Name, Value: value})
			replaced = true
		}
	}
	m.Headers = headers
	if !replaced {
		m.Add(name, value)
	}
}

func (m *Message) Add(name, value string) {
	m.Headers = append(m.Headers, Header{Name: name, Value: value})
}

// Remove deletes every header with that name.
func (m *Message) Remove(name string) {
	canon := CanonicalName(name)
	m.Headers = slices.DeleteFunc(m.Headers, func(h Header) bool {
		return CanonicalName(h.Name) == canon
	})
}

func (m *Message) CallID() string {
	return m.Get("Call-ID")
}

// CSeq returns the CSeq number and method.
func (m *Message) CSeq() (int, string) {
	fields := strings.Fields(m.Get("CSeq"))
	if len(fields) != 2 {
		return 0, ""
	}
	n, _ := strconv.Atoi(fields[0])
	return n, fields[1]
}

// ReliableRSeq returns the sequence number of a reliable provisional
// response to an INVITE, or zero (RFC 3262 sections 3 and 7.1).
func (m *Message) ReliableRSeq() int {
	if code := m.StatusCode(); code <= 100 || code >= 200 || !m.Requires("100rel") {
		return 0
	}
	if _, method := m.CSeq(); method != "INVITE" {
		return 0
	}
	n, err := strconv.ParseUint(m.Get("RSeq"), 10, 31)
	if err != nil {
		return 0
	}
	return int(n)
}

// RAck returns the RSeq and INVITE CSeq named by a PRACK (RFC 3262 section 7.2).
func (m *Message) RAck() (rseq, cseq int, ok bool) {
	fields := strings.Fields(m.Get("RAck"))
	if len(fields) != 3 || fields[2] != "INVITE" {
		return 0, 0, false
	}
	r, err := strconv.ParseUint(fields[0], 10, 31)
	if err != nil || r == 0 {
		return 0, 0, false
	}
	c, err := strconv.ParseUint(fields[1], 10, 31)
	return int(r), int(c), err == nil
}

func (m *Message) FromTag() string {
	tag, _ := HeaderParam(m.Get("From"), "tag")
	return tag
}

func (m *Message) ToTag() string {
	tag, _ := HeaderParam(m.Get("To"), "tag")
	return tag
}

// Branch returns the branch parameter of the top Via.
func (m *Message) Branch() string {
	branch, _ := HeaderParam(m.Get("Via"), "branch")
	return branch
}

// TxKey names a transaction: a request and its responses share it. Forks
// can share Call-ID and CSeq, but each has its own top Via branch.
type TxKey struct {
	CallID string
	CSeq   int
	Method string // the CSeq method
	Branch string
}

func (m *Message) TxKey() TxKey {
	n, method := m.CSeq()
	return TxKey{CallID: m.CallID(), CSeq: n, Method: method, Branch: m.Branch()}
}

// ContactURI returns the URI of the first Contact.
func (m *Message) ContactURI() string {
	return AddrURI(m.Get("Contact"))
}

// RouteSet returns the Route values a UA uses for requests in the dialog
// this message sets up (RFC 3261 section 12.1): the Record-Route values reversed
// for a received response (we are the UAC), in order for a received
// request (we are the UAS).
func (m *Message) RouteSet() []string {
	routes := m.Values("Record-Route")
	if !m.IsRequest() {
		slices.Reverse(routes)
	}
	return routes
}

// Requires reports whether the Require header lists the option tag.
func (m *Message) Requires(option string) bool {
	return slices.Contains(m.OptionTags("Require"), strings.ToLower(option))
}

// OptionTags returns the option tags a header such as Require or
// Supported lists, in lower case.
func (m *Message) OptionTags(name string) []string {
	var tags []string
	for _, v := range m.Values(name) {
		for tag := range strings.SplitSeq(v, ",") {
			if tag = strings.ToLower(strings.TrimSpace(tag)); tag != "" {
				tags = append(tags, tag)
			}
		}
	}
	return tags
}

// splitValues splits a header value at commas that are outside quotes
// and outside <...>.
func splitValues(v string) []string {
	var out []string
	for {
		end := firstValueEnd(v)
		if value := strings.TrimSpace(v[:end]); value != "" {
			out = append(out, value)
		}
		if end == len(v) {
			return out
		}
		v = v[end+1:]
	}
}

func firstValueEnd(v string) int {
	inQuotes, inAngle := false, false
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c == '\\' && inQuotes:
			i++
		case c == '"':
			inQuotes = !inQuotes
		case c == '<' && !inQuotes:
			inAngle = true
		case c == '>' && !inQuotes:
			inAngle = false
		case c == ',' && !inQuotes && !inAngle:
			return i
		}
	}
	return len(v)
}

// splitAddr splits a header value into its URI part and its header
// parameters:
//
//	"Bob" <sip:bob@x;transport=udp>;tag=1  ->  sip:bob@x;transport=udp   ;tag=1
//	sip:bob@x;tag=1                        ->  sip:bob@x                 ;tag=1
//	SIP/2.0/UDP host:5060;branch=z9hG4bK1  ->  SIP/2.0/UDP host:5060     ;branch=z9hG4bK1
func splitAddr(v string) (uri, params string) {
	if i := indexOutsideQuotes(v, '<'); i >= 0 {
		end := strings.IndexByte(v[i:], '>')
		if end < 0 {
			return v[i+1:], ""
		}
		return v[i+1 : i+end], v[i+end+1:]
	}
	if i := strings.IndexByte(v, ';'); i >= 0 {
		return strings.TrimSpace(v[:i]), v[i:]
	}
	return strings.TrimSpace(v), ""
}

func indexOutsideQuotes(s string, c byte) int {
	inQuotes := false
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && inQuotes:
			i++
		case s[i] == '"':
			inQuotes = !inQuotes
		case s[i] == c && !inQuotes:
			return i
		}
	}
	return -1
}

// AddrURI returns the URI of a name-addr or addr-spec header value.
func AddrURI(v string) string {
	uri, _ := splitAddr(v)
	return uri
}

// HeaderParam returns a header parameter, such as the tag of To or the
// branch of Via. ok is false when the parameter is absent.
func HeaderParam(v, name string) (value string, ok bool) {
	start, end, ok := headerParamBounds(v, name)
	if !ok {
		return "", false
	}
	_, value, _ = strings.Cut(v[start:end], "=")
	return strings.TrimSpace(value), true
}

// WithHeaderParam sets a parameter on the first header value, preserving
// the original spelling, spacing and other parameters.
func WithHeaderParam(v, name, value string) string {
	start, end, ok := headerParamBounds(v, name)
	if !ok {
		return v[:end] + ";" + name + "=" + value + v[end:]
	}
	_, old, hasValue := strings.Cut(v[start:end], "=")
	if !hasValue {
		return v[:end] + "=" + value + v[end:]
	}
	start = end - len(strings.TrimLeft(old, " \t"))
	end = start + len(strings.Trim(old, " \t"))
	return v[:start] + value + v[end:]
}

// headerParamBounds locates the entire name=value pair in the first
// header value. When absent, end is where a new parameter goes.
func headerParamBounds(v, name string) (start, end int, ok bool) {
	if strings.Contains(v, ",") {
		v = strings.TrimRight(v[:firstValueEnd(v)], " \t")
	}
	_, params := splitAddr(v)
	params = strings.TrimLeft(params, " \t")
	for strings.HasPrefix(params, ";") {
		params = params[1:]
		n := indexOutsideQuotes(params, ';')
		if n < 0 {
			n = len(params)
		}
		key, _, _ := strings.Cut(params[:n], "=")
		if strings.EqualFold(strings.TrimSpace(key), name) {
			start = len(v) - len(params)
			return start, start + n, true
		}
		params = params[n:]
	}
	return 0, len(v), false
}

// URIParam returns a parameter of the URI inside a header value, such as
// "lr" in Record-Route. ok is false when the parameter is absent.
func URIParam(v, name string) (value string, ok bool) {
	uri := AddrURI(v)
	i := strings.IndexByte(uri, ';')
	if i < 0 {
		return "", false
	}
	params, _, _ := strings.Cut(uri[i:], "?")
	return paramValue(params, name)
}

// paramValue looks up name in a ";a=1;b;c=2" parameter list.
func paramValue(params, name string) (string, bool) {
	for p := range strings.SplitSeq(params, ";") {
		key, value, _ := strings.Cut(p, "=")
		if strings.EqualFold(strings.TrimSpace(key), name) {
			return strings.TrimSpace(value), true
		}
	}
	return "", false
}

// URIHost returns the host of a sip: or sips: URI, without its port:
// "10.0.0.2" for sip:bob@10.0.0.2:5060;transport=udp.
func URIHost(uri string) string {
	_, rest, _ := strings.Cut(uri, ":")
	if _, hostport, ok := strings.Cut(rest, "@"); ok {
		rest = hostport
	}
	end := strings.IndexAny(rest, ":;?")
	if end < 0 {
		return rest
	}
	return rest[:end]
}

// URIUser returns the user part of a sip:, sips: or tel: URI.
func URIUser(uri string) string {
	_, rest, ok := strings.Cut(uri, ":")
	if !ok {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(uri), "tel:") {
		number, _, _ := strings.Cut(rest, ";")
		return number
	}
	userinfo, _, ok := strings.Cut(rest, "@")
	if !ok {
		return ""
	}
	user, _, _ := strings.Cut(userinfo, ":") // drop a password
	return user
}
