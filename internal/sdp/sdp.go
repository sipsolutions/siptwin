// Package sdp is a line-based SDP model (RFC 4566).
//
// Lines keep their order and unknown lines are kept, so an SDP is written
// back as it was read. Helpers read and edit lines by type ("c", "m", "a").
package sdp

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Line is one SDP line, such as Type "c" and Value "IN IP4 192.0.2.1".
// A line without "=" is kept with an empty Type and the whole text as Value.
type Line struct {
	Type  string
	Value string
}

func (l Line) String() string {
	if l.Type == "" {
		return l.Value
	}
	return l.Type + "=" + l.Value
}

// SDP is a session description: session lines, then media sections.
type SDP struct {
	Session []Line
	Media   []*Media
}

// Media is one media section. Lines[0] is its m= line.
type Media struct {
	Lines []Line
}

// Parse reads an SDP. It never fails: unexpected lines are kept as they are.
func Parse(text string) *SDP {
	s := &SDP{}
	for raw := range strings.SplitSeq(text, "\n") {
		raw = strings.TrimSuffix(raw, "\r")
		if raw == "" {
			continue
		}
		line := parseLine(raw)
		switch {
		case line.Type == "m":
			s.Media = append(s.Media, &Media{Lines: []Line{line}})
		case len(s.Media) > 0:
			m := s.Media[len(s.Media)-1]
			m.Lines = append(m.Lines, line)
		default:
			s.Session = append(s.Session, line)
		}
	}
	return s
}

func parseLine(raw string) Line {
	t, v, ok := strings.Cut(raw, "=")
	if !ok || len(t) != 1 {
		return Line{Value: raw}
	}
	return Line{Type: t, Value: v}
}

// String returns the SDP with CRLF line endings.
func (s *SDP) String() string {
	var b strings.Builder
	for _, l := range s.allLines() {
		b.WriteString(l.String())
		b.WriteString("\r\n")
	}
	return b.String()
}

func (s *SDP) allLines() []Line {
	lines := slices.Clone(s.Session)
	for _, m := range s.Media {
		lines = append(lines, m.Lines...)
	}
	return lines
}

// Get returns the value of the first line of that type, looking at the
// session section first, then the media sections. It returns "" when
// there is none.
func (s *SDP) Get(t string) string {
	for _, l := range s.allLines() {
		if l.Type == t {
			return l.Value
		}
	}
	return ""
}

// Set replaces every line of that type, in the session and in every media
// section. When there is none, it adds one to the session section.
func (s *SDP) Set(t, value string) {
	found := setAll(s.Session, t, value)
	for _, m := range s.Media {
		if setAll(m.Lines, t, value) {
			found = true
		}
	}
	if !found {
		s.Session = append(s.Session, Line{Type: t, Value: value})
	}
}

// Add appends a line, such as "a=x-test:1", to the session section.
func (s *SDP) Add(line string) {
	s.Session = append(s.Session, parseLine(line))
}

func setAll(lines []Line, t, value string) bool {
	found := false
	for i := range lines {
		if lines[i].Type == t {
			lines[i].Value = value
			found = true
		}
	}
	return found
}

// Get returns the value of the first line of that type in the section.
func (m *Media) Get(t string) string {
	for _, l := range m.Lines {
		if l.Type == t {
			return l.Value
		}
	}
	return ""
}

// Set replaces every line of that type in the section, or appends one.
func (m *Media) Set(t, value string) {
	if !setAll(m.Lines, t, value) {
		m.Lines = append(m.Lines, Line{Type: t, Value: value})
	}
}

func (m *Media) Add(line string) {
	m.Lines = append(m.Lines, parseLine(line))
}

func (l Line) isDirection() bool {
	directions := []string{"sendrecv", "sendonly", "recvonly", "inactive"}
	return l.Type == "a" && slices.Contains(directions, l.Value)
}

// SetAttr replaces the attribute a=name:value, or appends it. An empty
// value gives a flag attribute "a=name". Setting a direction replaces all
// previous directions in this media section.
func (m *Media) SetAttr(name, value string) {
	attr := Line{Type: "a", Value: name}
	if value != "" {
		attr.Value += ":" + value
	}
	direction := attr.isDirection()
	for i, l := range m.Lines {
		if direction && l.isDirection() {
			// Keep the first direction's position even if there were several.
			m.Lines = slices.DeleteFunc(m.Lines, Line.isDirection)
			m.Lines = slices.Insert(m.Lines, i, attr)
			return
		}
		if n, _, _ := strings.Cut(l.Value, ":"); l.Type == "a" && n == name {
			m.Lines[i] = attr
			return
		}
	}
	m.Lines = append(m.Lines, attr)
}

// RemoveAttr deletes every a=name line of the section.
func (m *Media) RemoveAttr(name string) {
	m.Lines = slices.DeleteFunc(m.Lines, func(l Line) bool {
		n, _, _ := strings.Cut(l.Value, ":")
		return l.Type == "a" && n == name
	})
}

// mFields returns the fields of the m= line: kind, port, proto, formats...
func (m *Media) mFields() []string {
	return strings.Fields(m.Lines[0].Value)
}

// Kind returns the media type, such as "audio".
func (m *Media) Kind() string {
	if f := m.mFields(); len(f) > 0 {
		return f[0]
	}
	return ""
}

func (m *Media) Port() int {
	f := m.mFields()
	if len(f) < 2 {
		return 0
	}
	port, _, _ := strings.Cut(f[1], "/") // "49170/2" has a port count
	n, _ := strconv.Atoi(port)
	return n
}

func (m *Media) SetPort(port int) {
	f := m.mFields()
	if len(f) < 2 {
		return
	}
	f[1] = strconv.Itoa(port)
	m.Lines[0].Value = strings.Join(f, " ")
}

// Proto returns the transport protocol of the m= line, such as "RTP/AVP".
func (m *Media) Proto() string {
	if f := m.mFields(); len(f) > 2 {
		return f[2]
	}
	return ""
}

// Formats returns the payload formats of the m= line.
func (m *Media) Formats() []string {
	if f := m.mFields(); len(f) > 3 {
		return f[3:]
	}
	return nil
}

// G711 prefers PCMA ("8") over PCMU ("0") and returns "" if neither is present.
func G711(formats []string) string {
	switch {
	case slices.Contains(formats, "8"):
		return "8"
	case slices.Contains(formats, "0"):
		return "0"
	default:
		return ""
	}
}

// staticNames are the static RTP payload types (RFC 3551) that SIP calls
// use, named for formats that have no a=rtpmap.
var staticNames = map[string]string{
	"0": "PCMU", "3": "GSM", "4": "G723", "8": "PCMA", "9": "G722", "13": "CN", "18": "G729",
}

// Codecs returns the names of the payload formats of m, in m= line order:
// the encoding name of the format's a=rtpmap ("telephone-event"), else its
// static name ("PCMU" for 0), else the format itself.
func (m *Media) Codecs() []string {
	rtpmap := map[string]string{}
	for _, l := range m.Lines {
		if n, v, _ := strings.Cut(l.Value, ":"); l.Type == "a" && n == "rtpmap" {
			pt, encoding, _ := strings.Cut(v, " ") // "101 telephone-event/8000"
			name, _, _ := strings.Cut(strings.TrimSpace(encoding), "/")
			rtpmap[pt] = name
		}
	}
	var codecs []string
	for _, f := range m.Formats() {
		switch {
		case rtpmap[f] != "":
			codecs = append(codecs, rtpmap[f])
		case staticNames[f] != "":
			codecs = append(codecs, staticNames[f])
		default:
			codecs = append(codecs, f)
		}
	}
	return codecs
}

// Summary describes the streams in one line, for logs: the codecs of each
// stream, separated by "; ". Streams other than audio start with their
// kind, and a declined stream (port 0) reads "declined":
//
//	PCMA,telephone-event
//	PCMU; video H264
//	PCMU; video declined
func (s *SDP) Summary() string {
	var streams []string
	for _, m := range s.Media {
		text := strings.Join(m.Codecs(), ",")
		if m.Port() == 0 {
			text = "declined"
		}
		if m.Kind() != "audio" {
			text = m.Kind() + " " + text
		}
		streams = append(streams, text)
	}
	if len(streams) == 0 {
		return "no media"
	}
	return strings.Join(streams, "; ")
}

// Connection returns the address that applies to media section m: its own
// c= line, or else the session c= line. "/ttl" suffixes are removed.
func (s *SDP) Connection(m *Media) string {
	c := m.Get("c")
	if c == "" {
		for _, l := range s.Session {
			if l.Type == "c" {
				c = l.Value
				break
			}
		}
	}
	f := strings.Fields(c) // "IN IP4 192.0.2.1"
	if len(f) != 3 {
		return ""
	}
	addr, _, _ := strings.Cut(f[2], "/")
	return addr
}

// AudioWith returns the first enabled G.711 audio section, the matching
// section in other (if supplied), and their common formats. SDP pairs
// media sections by position (RFC 3264 section 6).
func (s *SDP) AudioWith(other *SDP) (*Media, *Media, []string) {
	for i, m := range s.Media {
		if m.Kind() != "audio" || m.Port() == 0 {
			continue
		}
		var peer *Media
		formats := m.Formats()
		if other != nil {
			if i >= len(other.Media) {
				break
			}
			peer = other.Media[i]
			if peer.Kind() != "audio" || peer.Port() == 0 {
				continue
			}
			accepted := peer.Formats()
			formats = slices.DeleteFunc(formats, func(f string) bool { return !slices.Contains(accepted, f) })
		}
		if G711(formats) != "" {
			return m, peer, formats
		}
	}
	return nil, nil, nil
}

// Direction returns the direction attribute that applies to m
// ("sendrecv", "sendonly", "recvonly" or "inactive").
func (s *SDP) Direction(m *Media) string {
	for _, l := range m.Lines {
		if l.isDirection() {
			return l.Value
		}
	}
	for _, l := range s.Session {
		if l.isDirection() {
			return l.Value
		}
	}
	return "sendrecv"
}

// Answer builds an answer to offer (RFC 3264) for siptwin's RTP:
//
//   - a new o= line, and c= set to ip;
//   - the stream selected by AudioWith gets port and PCMA (8) or PCMU (0),
//     plus telephone-event when it is offered;
//   - every other stream is declined with port 0;
//   - the direction is mirrored: sendonly becomes recvonly and the reverse.
func Answer(offer *SDP, ip string, port int) *SDP {
	ans := Parse(fmt.Sprintf("v=0\no=siptwin 1 1 IN IP4 %s\ns=-\nc=IN IP4 %s\nt=0 0\n", ip, ip))
	audio, _, _ := offer.AudioWith(nil)
	for _, om := range offer.Media {
		if om == audio {
			ans.Media = append(ans.Media, answerAudio(offer, om, port))
		} else {
			ans.Media = append(ans.Media, declined(om))
		}
	}
	return ans
}

func declined(om *Media) *Media {
	first := ""
	if f := om.Formats(); len(f) > 0 {
		first = f[0]
	}
	return &Media{Lines: []Line{{Type: "m", Value: fmt.Sprintf("%s 0 %s %s", om.Kind(), om.Proto(), first)}}}
}

func answerAudio(offer *SDP, om *Media, port int) *Media {
	codec := G711(om.Formats())
	formats := []string{codec}
	event := om.TelephoneEvent()
	if event != "" {
		formats = append(formats, event)
	}
	m := &Media{Lines: []Line{{Type: "m", Value: fmt.Sprintf("audio %d %s %s", port, om.Proto(), strings.Join(formats, " "))}}}
	if codec == "0" {
		m.Add("a=rtpmap:0 PCMU/8000")
	} else {
		m.Add("a=rtpmap:8 PCMA/8000")
	}
	if event != "" {
		m.Add("a=rtpmap:" + event + " telephone-event/8000")
		for _, l := range om.Lines {
			if l.Type == "a" && strings.HasPrefix(l.Value, "fmtp:"+event+" ") {
				m.Lines = append(m.Lines, l)
			}
		}
	}
	switch offer.Direction(om) {
	case "sendonly":
		m.Add("a=recvonly")
	case "recvonly":
		m.Add("a=sendonly")
	case "inactive":
		m.Add("a=inactive")
	}
	return m
}

// Attr returns the value of the section's first a=name or a=name:value
// line, and whether there is one.
func (m *Media) Attr(name string) (string, bool) {
	for _, l := range m.Lines {
		if l.Type != "a" {
			continue
		}
		if l.Value == name {
			return "", true
		}
		if value, ok := strings.CutPrefix(l.Value, name+":"); ok {
			return value, true
		}
	}
	return "", false
}

// TelephoneEvent returns the payload type of telephone-event (RFC 4733
// DTMF), or "".
func (m *Media) TelephoneEvent() string {
	formats := m.Formats()
	for i, codec := range m.Codecs() {
		if strings.EqualFold(codec, "telephone-event") {
			return formats[i]
		}
	}
	return ""
}
