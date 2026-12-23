package sdp

import (
	"strings"
	"testing"
)

const offerText = "v=0\r\n" +
	"o=alice 2890844526 2890844526 IN IP4 192.0.2.1\r\n" +
	"s=-\r\n" +
	"c=IN IP4 192.0.2.1\r\n" +
	"t=0 0\r\n" +
	"a=sendonly\r\n" +
	"m=audio 49168 RTP/AVP 18\r\n" +
	"m=audio 49170 RTP/AVP 0 8 101\r\n" +
	"a=rtpmap:8 PCMA/8000\r\n" +
	"a=rtpmap:101 telephone-event/8000\r\n" +
	"a=fmtp:101 0-15\r\n" +
	"m=video 51372 RTP/AVP 31\r\n"

func TestAnswer(t *testing.T) {
	offer := Parse(offerText)
	ans := Answer(offer, "10.0.0.2", 6000)
	want := "v=0\r\n" +
		"o=siptwin 1 1 IN IP4 10.0.0.2\r\n" +
		"s=-\r\n" +
		"c=IN IP4 10.0.0.2\r\n" +
		"t=0 0\r\n" +
		"m=audio 0 RTP/AVP 18\r\n" +
		"m=audio 6000 RTP/AVP 8 101\r\n" +
		"a=rtpmap:8 PCMA/8000\r\n" +
		"a=rtpmap:101 telephone-event/8000\r\n" +
		"a=fmtp:101 0-15\r\n" +
		"a=recvonly\r\n" +
		"m=video 0 RTP/AVP 31\r\n"
	if got := ans.String(); got != want {
		t.Errorf("answer:\n%s\nwant:\n%s", got, want)
	}
	if m, _, _ := offer.AudioWith(nil); m == nil || m.Port() != 49170 {
		t.Error("RTP must target the stream accepted in the answer")
	}
}

func TestAnswerCodecFallback(t *testing.T) {
	for _, tt := range []struct {
		formats string
		want    string
	}{
		{"18 0", "0"},
		{"18", ""},
	} {
		ans := Answer(Parse("v=0\r\nm=audio 4000 RTP/AVP "+tt.formats+"\r\n"), "10.0.0.2", 6000)
		var got string
		if audio := ans.Media[0]; audio.Port() != 0 {
			got = strings.Join(audio.Formats(), " ")
		}
		if got != tt.want {
			t.Errorf("offer with formats %q: answered audio formats %q, want %q", tt.formats, got, tt.want)
		}
	}
}
