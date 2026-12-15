package sdp

import (
	"slices"
	"strings"
	"testing"
)

const offer = "v=0\r\n" +
	"o=alice 2890844526 2890844526 IN IP4 192.0.2.1\r\n" +
	"s=-\r\n" +
	"c=IN IP4 192.0.2.1\r\n" +
	"t=0 0\r\n" +
	"a=sendonly\r\n" +
	"m=audio 49170 RTP/AVP 8 0 101\r\n" +
	"c=IN IP4 192.0.2.9/127\r\n" +
	"a=rtpmap:8 PCMA/8000\r\n" +
	"a=rtpmap:101 telephone-event/8000\r\n" +
	"a=fmtp:101 0-15\r\n" +
	"m=video 51372 RTP/AVP 31\r\n" +
	"weird line kept\r\n"

func TestRoundTrip(t *testing.T) {
	if got := Parse(offer).String(); got != offer {
		t.Errorf("round trip differs:\n%s", got)
	}
}

func TestGetSetAdd(t *testing.T) {
	s := Parse(offer)
	if got := s.Get("c"); got != "IN IP4 192.0.2.1" {
		t.Errorf("Get(c) = %q", got)
	}
	s.Set("c", "IN IP4 10.0.0.1")
	if strings.Count(s.String(), "c=IN IP4 10.0.0.1") != 2 {
		t.Errorf("Set must replace session and media c= lines:\n%s", s)
	}
	s.Set("b", "AS:64")
	s.Add("a=x-test:1")
	if s.Session[len(s.Session)-2].String() != "b=AS:64" || s.Session[len(s.Session)-1].String() != "a=x-test:1" {
		t.Errorf("Set of a missing type and Add must append to the session: %v", s.Session)
	}
}

func TestMedia(t *testing.T) {
	s := Parse(offer)
	m := s.Media[0]
	if m.Kind() != "audio" || m.Port() != 49170 || m.Proto() != "RTP/AVP" || !slices.Equal(m.Formats(), []string{"8", "0", "101"}) {
		t.Errorf("m= fields: %s %d %s %v", m.Kind(), m.Port(), m.Proto(), m.Formats())
	}
	if got := s.Connection(m); got != "192.0.2.9" {
		t.Errorf("media-level c= must win and lose its /ttl, got %q", got)
	}
	if got := s.Connection(s.Media[1]); got != "192.0.2.1" {
		t.Errorf("session c= applies to video, got %q", got)
	}
	m.SetPort(4000)
	m.SetAttr("ptime", "20")
	m.SetAttr("ptime", "30")
	m.RemoveAttr("fmtp")
	text := s.String()
	if !strings.Contains(text, "m=audio 4000 ") || strings.Count(text, "a=ptime:") != 1 || !strings.Contains(text, "a=ptime:30\r\n") {
		t.Errorf("SetPort or SetAttr:\n%s", text)
	}
	if strings.Contains(text, "a=fmtp") {
		t.Error("fmtp should be removed")
	}
	if s.Direction(m) != "sendonly" {
		t.Errorf("session direction applies, got %q", s.Direction(m))
	}
}

func TestAnswer(t *testing.T) {
	ans := Answer(Parse(offer), "10.0.0.2", 6000)
	want := "v=0\r\n" +
		"o=siptwin 1 1 IN IP4 10.0.0.2\r\n" +
		"s=-\r\n" +
		"c=IN IP4 10.0.0.2\r\n" +
		"t=0 0\r\n" +
		"m=audio 6000 RTP/AVP 8 101\r\n" +
		"a=rtpmap:8 PCMA/8000\r\n" +
		"a=rtpmap:101 telephone-event/8000\r\n" +
		"a=fmtp:101 0-15\r\n" +
		"a=recvonly\r\n" +
		"m=video 0 RTP/AVP 31\r\n"
	if got := ans.String(); got != want {
		t.Errorf("answer:\n%s\nwant:\n%s", got, want)
	}
	if m, ok := ans.Audio(); !ok || m.Port() != 6000 {
		t.Error("Audio() must find the answered stream")
	}
}

func TestG711PrefersPCMA(t *testing.T) {
	for line, want := range map[string]string{
		"m=audio 4000 RTP/AVP 0 8 101": "8",
		"m=audio 4000 RTP/AVP 18 0":    "0",
		"m=audio 4000 RTP/AVP 18":      "",
	} {
		if got := Parse(line + "\r\n").Media[0].G711(); got != want {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
	}
}

func TestAnswerWithoutG711(t *testing.T) {
	ans := Answer(Parse("v=0\r\nm=audio 4000 RTP/AVP 18\r\n"), "10.0.0.2", 6000)
	if _, ok := ans.Audio(); ok {
		t.Errorf("a stream without PCMU/PCMA must be declined:\n%s", ans)
	}
}

func TestSummary(t *testing.T) {
	tests := []struct{ sdp, want string }{
		{offer, "PCMA,PCMU,telephone-event; video 31"},
		{"m=audio 4000 RTP/AVP 0 8 18 13\r\n", "PCMU,PCMA,G729,CN"},
		{"m=audio 4000 RTP/AVP 96\r\na=rtpmap:96 opus/48000/2\r\n", "opus"},
		{"m=audio 4000 RTP/AVP 97\r\n", "97"},
		{"m=audio 4000 RTP/AVP 0\r\nm=video 0 RTP/AVP 96\r\n", "PCMU; video declined"},
		{"m=audio 0 RTP/AVP 0\r\n", "declined"},
		{"v=0\r\n", "no media"},
	}
	for _, tt := range tests {
		if got := Parse(tt.sdp).Summary(); got != tt.want {
			t.Errorf("Summary of %q = %q, want %q", tt.sdp, got, tt.want)
		}
	}
}
