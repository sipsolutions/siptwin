// Package sip is the SIP message model used everywhere in siptwin.
//
// A Message keeps every header line exactly as it was received: order,
// case, compact names and spacing. Writing a parsed message back gives the
// same bytes. A header loses its original text only when it is edited.
package sip

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// NewID returns 16 random hex digits for a Call-ID, tag, branch or digest nonce.
func NewID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// NewBranch returns a Via branch with the SIP magic cookie.
func NewBranch() string { return "z9hG4bK" + NewID() }

// Message is a SIP request or response.
type Message struct {
	StartLine string   // "INVITE sip:bob@example.com SIP/2.0" or "SIP/2.0 200 OK"
	Headers   []Header // in message order
	Body      []byte

	// A strict-routed re-INVITE puts the target in its last Route.
	// Keep it for a target refresh in the ACK, since the wire format
	// alone cannot distinguish this Route from another proxy.
	strictTarget string
}

// Header is one header line.
type Header struct {
	Name  string // as written, for example "Via" or "v"
	Value string // the value, with line folding removed and spaces trimmed
	Raw   string // the original line(s) without the final CRLF; empty for new or edited headers
}

// String returns the header line as it is written in a message.
func (h Header) String() string {
	if h.Raw != "" {
		return h.Raw
	}
	return h.Name + ": " + h.Value
}

// Parse parses a message received from the network. The body is cut to
// Content-Length when the header is present.
func Parse(b []byte) (*Message, error) {
	m, err := ParseText(b)
	if err != nil {
		return nil, err
	}
	if v := m.Get("Content-Length"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("bad Content-Length %q", v)
		}
		if n > len(m.Body) {
			return nil, fmt.Errorf("body is %d bytes, shorter than Content-Length %d", len(m.Body), n)
		}
		m.Body = m.Body[:n]
	}
	return m, nil
}

// ParseText parses a message written by hand or rendered from a template.
// Unlike Parse it ignores Content-Length and keeps the whole body.
func ParseText(b []byte) (*Message, error) {
	head, body := splitHeadBody(b)
	lines := strings.Split(string(head), "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	if lines[0] == "" {
		return nil, errors.New("empty message")
	}
	m := &Message{StartLine: lines[0], Body: body}
	if err := checkStartLine(m.StartLine); err != nil {
		return nil, err
	}
	for _, line := range lines[1:] {
		if line == "" {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			// A folded line continues the previous header.
			if len(m.Headers) == 0 {
				return nil, fmt.Errorf("folded line before any header: %q", line)
			}
			h := &m.Headers[len(m.Headers)-1]
			h.Raw += "\r\n" + line
			h.Value = strings.TrimSpace(h.Value + " " + strings.TrimSpace(line))
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(name) == "" {
			return nil, fmt.Errorf("malformed header line %q", line)
		}
		m.Headers = append(m.Headers, Header{
			Name:  strings.TrimSpace(name),
			Value: strings.TrimSpace(value),
			Raw:   line,
		})
	}
	return m, nil
}

// splitHeadBody splits a message at the first empty line.
func splitHeadBody(b []byte) (head, body []byte) {
	crlf := bytes.Index(b, []byte("\r\n\r\n"))
	lf := bytes.Index(b, []byte("\n\n"))
	switch {
	case crlf >= 0 && (lf < 0 || crlf < lf):
		return b[:crlf], b[crlf+4:]
	case lf >= 0:
		return b[:lf], b[lf+2:]
	default:
		return bytes.TrimRight(b, "\r\n"), nil
	}
}

func checkStartLine(line string) error {
	if strings.HasPrefix(line, "SIP/2.0 ") {
		code, _, _ := strings.Cut(line[len("SIP/2.0 "):], " ")
		if n, err := strconv.Atoi(code); err != nil || n < 100 || n > 699 {
			return fmt.Errorf("bad status line %q", line)
		}
		return nil
	}
	parts := strings.Split(line, " ")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] != "SIP/2.0" {
		return fmt.Errorf("bad start line %q", line)
	}
	return nil
}

// UpdateContentLength sets Content-Length to the current body size in bytes.
// Raw sends skip this so a scenario can supply a deliberately wrong length.
func (m *Message) UpdateContentLength() {
	m.Set("Content-Length", strconv.Itoa(len(m.Body)))
}

func (m *Message) Bytes() []byte {
	return []byte(m.String())
}

// String returns the message as it is sent on the network.
func (m *Message) String() string {
	var b strings.Builder
	b.WriteString(m.StartLine)
	b.WriteString("\r\n")
	for _, h := range m.Headers {
		b.WriteString(h.String())
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	b.Write(m.Body)
	return b.String()
}

// Clone returns a deep copy of the message.
func (m *Message) Clone() *Message {
	c := *m
	c.Headers = slices.Clone(m.Headers)
	c.Body = bytes.Clone(m.Body)
	return &c
}

func (m *Message) IsRequest() bool {
	return !strings.HasPrefix(m.StartLine, "SIP/")
}

// Method returns the method of a request, or "" for a response.
func (m *Message) Method() string {
	if !m.IsRequest() {
		return ""
	}
	method, _, _ := strings.Cut(m.StartLine, " ")
	return method
}

// RequestURI returns the Request-URI of a request, or "" for a response.
func (m *Message) RequestURI() string {
	if !m.IsRequest() {
		return ""
	}
	parts := strings.Split(m.StartLine, " ")
	if len(parts) < 2 {
		return ""
	}
	return parts[1]
}

// StatusCode returns the status code of a response, or 0 for a request.
func (m *Message) StatusCode() int {
	if m.IsRequest() {
		return 0
	}
	code, _, _ := strings.Cut(strings.TrimPrefix(m.StartLine, "SIP/2.0 "), " ")
	n, _ := strconv.Atoi(code)
	return n
}

// Reason returns the reason phrase of a response, or "" for a request.
func (m *Message) Reason() string {
	if m.IsRequest() {
		return ""
	}
	_, reason, _ := strings.Cut(strings.TrimPrefix(m.StartLine, "SIP/2.0 "), " ")
	return reason
}

// Summary returns a short description for logs:
// "INVITE sip:bob@example.com" or "200 OK (INVITE)".
func (m *Message) Summary() string {
	if m.IsRequest() {
		return strings.TrimSuffix(m.StartLine, " SIP/2.0")
	}
	_, method := m.CSeq()
	return fmt.Sprintf("%s (%s)", strings.TrimPrefix(m.StartLine, "SIP/2.0 "), method)
}

// HasSDP reports whether the message carries an SDP body.
func (m *Message) HasSDP() bool {
	return len(m.Body) > 0 && strings.Contains(strings.ToLower(m.Get("Content-Type")), "application/sdp")
}
