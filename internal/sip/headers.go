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
	canon := CanonicalName(name)
	replaced := false
	headers := m.Headers[:0]
	for _, h := range m.Headers {
		if CanonicalName(h.Name) != canon {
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
	for _, v := range m.Values("Require") {
		for tag := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tag), option) {
				return true
			}
		}
	}
	return false
}

// splitValues splits a header value at commas that are outside quotes
// and outside <...>.
func splitValues(v string) []string {
	var out []string
	inQuotes, inAngle, start := false, false, 0
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c == '\\' && inQuotes:
			i++ // skip the escaped character
		case c == '"':
			inQuotes = !inQuotes
		case c == '<' && !inQuotes:
			inAngle = true
		case c == '>' && !inQuotes:
			inAngle = false
		case c == ',' && !inQuotes && !inAngle:
			out = appendTrimmed(out, v[start:i])
			start = i + 1
		}
	}
	return appendTrimmed(out, v[start:])
}

func appendTrimmed(out []string, s string) []string {
	if s = strings.TrimSpace(s); s != "" {
		out = append(out, s)
	}
	return out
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
	_, params := splitAddr(v)
	return paramValue(params, name)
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
