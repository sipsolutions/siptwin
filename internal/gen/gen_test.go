package gen

import (
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	lua "github.com/yuin/gopher-lua"

	"siptwin/internal/capture"
	"siptwin/internal/sip"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

var captureStart = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

// wire turns a ladder message into wire format: CRLF line ends and the real
// Content-Length. Other text (RTP) is returned as it is.
func wire(text string) []byte {
	if !strings.Contains(text, "SIP/2.0") {
		return []byte(text)
	}
	text = strings.ReplaceAll(text, "\n", "\r\n")
	_, body, _ := strings.Cut(text, "\r\n\r\n")
	return []byte(strings.Replace(text, "Content-Length: N", fmt.Sprintf("Content-Length: %d", len(body)), 1))
}

// readLadder writes a ladder to a pcap file and reads it back, as gen
// reads a real capture.
func readLadder(t *testing.T, ladder []packet) []capture.Datagram {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ladder.pcap")
	w, err := capture.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ladder {
		at := captureStart.Add(time.Duration(p.ms) * time.Millisecond)
		w.Tap(at, netip.MustParseAddrPort(p.src), netip.MustParseAddrPort(p.dst), wire(p.text))
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	datagrams, err := capture.ReadUDP(path)
	if err != nil {
		t.Fatal(err)
	}
	return datagrams
}

func TestGolden(t *testing.T) {
	cases := []struct {
		name   string
		ladder []packet
		sut    []string
	}{
		{"basic_call", basicCall, []string{sut}},
		{"basic_call_uas", basicCall, []string{alice}}, // the other side of the same call
		{"two_legs", twoLegs, []string{"10.0.0.2"}},
		{"cancel", cancel, []string{sut}},
		{"late_offer", lateOffer, []string{sut}},
		{"platform", platform, []string{"10.0.0.2"}},                   // a B2BUA with two profiles on one IP
		{"platform_b2bua", platform, []string{carrier, proxy, farEnd}}, // the B2BUA's twin
		{"auth", auth, []string{sut}},
		{"prack", prack, []string{sut}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := Generate(readLadder(t, c.ladder), Options{SUT: c.sut, Source: c.name + ".pcap"})
			if err != nil {
				t.Fatal(err)
			}
			L := lua.NewState()
			defer L.Close()
			if _, err := L.LoadString(got); err != nil {
				t.Errorf("the generated scenario is not valid Lua: %v\n%s", err, got)
			}
			golden := filepath.Join("testdata", c.name+".lua")
			if *update {
				if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("%v (run go test ./internal/gen -update to create it)", err)
			}
			if got != string(want) {
				t.Errorf("%s differs from the generated scenario (run go test ./internal/gen -update and review the diff):\n%s", golden, got)
			}
		})
	}
}

func TestHeaderParameters(t *testing.T) {
	invite := basicCall[0]
	invite.text = strings.Replace(invite.text, ";tag=alice-tag", ";tag=alice;foo=1", 1)
	invite.text = strings.Replace(invite.text, ";branch=", ";Branch = ", 1)
	got, err := Generate(readLadder(t, []packet{invite}), Options{SUT: []string{sut}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`From: "Alice" <sip:alice@{{local_ip}}>;tag={{tag}};foo=1`,
		"Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};Branch = {{branch}};rport",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

// TestCancelAckHelpers checks when a CANCEL or an ACK is written with its
// helper: with extra headers in the headers option, and as a template when
// the helper would not build what the capture shows.
func TestCancelAckHelpers(t *testing.T) {
	edit := func(ms int, old, new string) []packet {
		ladder := slices.Clone(cancel)
		for i, p := range ladder {
			if p.ms == ms {
				ladder[i].text = strings.Replace(p.text, old, new, 1)
			}
		}
		return ladder
	}
	ackWithoutTag := edit(1054, "To: <sip:+33123456@10.0.0.2>;tag=s1", "To: <sip:+33123456@10.0.0.2>")
	for _, c := range []struct {
		name   string
		ladder []packet
		want   string
	}{
		{"extra header", edit(1050, "CSeq: 1 CANCEL\n", "CSeq: 1 CANCEL\nReason: Q.850;cause=16\n"),
			"alice:cancel(alice_invite, {\n  headers = [[\nReason: Q.850;cause=16\n]],\n})\n"},
		{"ACK without the 487's To tag", ackWithoutTag,
			"alice:send [[\nACK sip:+33123456@{{remote_ip}}:{{remote_port}} SIP/2.0\n"},
		{"the ACK template does not need the 487", ackWithoutTag,
			"\nalice:expect { 487, method = \"INVITE\" }\n"},
		{"CANCEL without Max-Forwards", edit(1050, "Max-Forwards: 70\n", ""),
			"alice:send [[\nCANCEL sip:+33123456@{{remote_ip}}:{{remote_port}} SIP/2.0\n"},
	} {
		got, err := Generate(readLadder(t, c.ladder), Options{SUT: []string{sut}})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: no %q in:\n%s", c.name, c.want, got)
		}
	}
}

// TestCredentialsWithoutChallenge checks that credentials answering no
// challenge the UA received are replayed as captured.
func TestCredentialsWithoutChallenge(t *testing.T) {
	ladder := slices.Clone(auth)
	for i, p := range ladder {
		ladder[i].text = strings.ReplaceAll(p.text, `Proxy-Authenticate: Digest realm="sut.example"`, `Proxy-Authenticate: Digest realm="other"`)
	}
	got, err := Generate(readLadder(t, ladder), Options{SUT: []string{sut}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, ":authorize(") || !strings.Contains(got, "\nProxy-Authorization: Digest username=\"alice\", realm=\"sut.example\"") {
		t.Errorf("the credentials must stay as captured:\n%s", got)
	}
}

func TestReplayAddresses(t *testing.T) {
	datagrams := readLadder(t, twoLegs)
	got, err := Generate(datagrams, Options{SUT: []string{"10.0.0.2"}, Replay: map[string]string{
		"a": "172.30.0.1:5061", "b": "172.30.0.1:5081",
		"sut": "172.30.0.10", "sb": "172.30.0.10:5080",
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`local alice = ua { name = "alice", bind = vars.a or "172.30.0.1:5061",`,
		`remote = vars.sa or vars.sut or "172.30.0.10:5060" }`, // sut applies to every UA
		`local bob = ua { name = "bob", bind = vars.b or "172.30.0.1:5081",`,
		`remote = vars.sb or vars.sut or "172.30.0.10:5080" }`, // sb wins over sut
		"-- alice  10.0.0.1:5060         10.0.0.2:5060         -v a=ip:port -v sa=ip:port\n",
		"-- Replay addresses (siptwin gen -v): a=172.30.0.1:5061 b=172.30.0.1:5081 sb=172.30.0.10:5080 sut=172.30.0.10:5060\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
	for _, c := range []struct {
		replay map[string]string
		want   string
	}{
		{map[string]string{"alice": "172.30.0.1:5061"}, "-v alice: no such name in this capture (names: sut, a, sa, b, sb)"},
		{map[string]string{"a": "example.com:5061"}, "-v a=example.com:5061: want an IPv4 ip:port or ip"},
	} {
		if _, err := Generate(datagrams, Options{SUT: []string{"10.0.0.2"}, Replay: c.replay}); err == nil || err.Error() != c.want {
			t.Errorf("replay %v: got %v, want %q", c.replay, err, c.want)
		}
	}
}

func TestRTPUsesNegotiatedCodec(t *testing.T) {
	offer := &sip.Message{StartLine: "INVITE sip:bob@x SIP/2.0", Body: []byte("m=audio 4000 RTP/AVP 0\r\n")}
	offer.Add("Content-Type", "application/sdp")
	answer := &sip.Message{StartLine: "SIP/2.0 200 OK", Body: []byte("m=audio 5000 RTP/AVP 0\r\n")}
	answer.Add("Content-Type", "application/sdp")
	f := &flow{}
	s := &step{sent: true, ua: &uaInfo{name: "alice", flow: f}, msg: Message{SIP: answer}}
	target := &step{name: "invite", msg: Message{SIP: offer}}
	code := rtpStart(s, target)
	if !strings.Contains(code, "codec = \"0\"") {
		t.Errorf("RTP did not use the codec selected by the answer: %s", code)
	}
}

// An empty header stays literal rather than read from a received message
// that does not have it. On the UAS side, the INVITE it received has no
// Subject, and its 180 has an empty one.
func TestEmptyHeaderStaysLiteral(t *testing.T) {
	ladder := slices.Clone(basicCall)
	for i := range ladder {
		if strings.HasPrefix(ladder[i].text, "SIP/2.0 180") {
			ladder[i].text = strings.Replace(ladder[i].text, "Content-Length", "Subject: \nContent-Length", 1)
		}
	}
	code, err := Generate(readLadder(t, ladder), Options{SUT: []string{alice}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(code, `header("Subject")`) || !strings.Contains(code, "Subject: \n") {
		t.Errorf("the empty Subject must stay literal, not be read from the INVITE:\n%s", code)
	}
}

// A response matches its request by the CSeq values, not the CSeq text.
func TestCSeqSpacing(t *testing.T) {
	ladder := slices.Clone(basicCall)
	ladder[0].text = strings.Replace(ladder[0].text, "CSeq: 1 INVITE", "CSeq: 1   INVITE", 1)
	code, err := Generate(readLadder(t, ladder), Options{SUT: []string{alice}}) // the UAS side
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(code, "alice:reply(alice_invite, 180") || strings.Contains(code, "z9hG4bK-a1") {
		t.Errorf("the 180 must reply to the INVITE, not repeat its captured branch:\n%s", code)
	}
}

// reinviteCall is basicCall with a re-INVITE from alice before the BYE:
// its offer, and the SUT's final response (code, and an answer when 200).
func reinviteCall(offer string, code int, answer string) []packet {
	head := `Via: SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK-r1;rport
From: "Alice" <sip:alice@10.0.0.1>;tag=alice-tag
To: <sip:+33123456@10.0.0.2>;tag=sut-tag
Call-ID: call-1@10.0.0.1
`
	sdp := func(ip, body string) string {
		return "Content-Type: application/sdp\nContent-Length: N\n\nv=0\no=x 1 2 IN IP4 " + ip + "\ns=-\nc=IN IP4 " + ip + "\nt=0 0\n" + body
	}
	response := fmt.Sprintf("SIP/2.0 %d %s\n%sCSeq: 3 INVITE\nContact: <sip:sut-c1@10.0.0.2:5060>\n", code, sip.ReasonPhrase(code), head)
	if code == 200 {
		response += sdp("10.0.0.2", answer)
	} else {
		response += "Content-Length: N\n\n"
	}
	var ladder []packet
	for _, p := range basicCall {
		if strings.HasPrefix(p.text, "BYE ") {
			ladder = append(ladder,
				packet{1700, alice, sut, "INVITE sip:sut-c1@10.0.0.2:5060 SIP/2.0\n" + head + "CSeq: 3 INVITE\nContact: <sip:alice@10.0.0.1:5060>\n" + sdp("10.0.0.1", offer)},
				packet{1710, sut, alice, response},
				packet{1720, alice, sut, "ACK sip:sut-c1@10.0.0.2:5060 SIP/2.0\n" + strings.Replace(head, "z9hG4bK-r1", "z9hG4bK-r2", 1) + "CSeq: 3 ACK\nContent-Length: N\n\n"})
		}
		p.text = strings.Replace(p.text, "CSeq: 2 BYE", "CSeq: 4 BYE", 1)
		ladder = append(ladder, p)
	}
	return ladder
}

// A refused re-INVITE leaves the call and its RTP as they were: RTP stops
// only before the BYE.
func TestRefusedReinviteKeepsRTP(t *testing.T) {
	ladder := reinviteCall("m=audio 40000 RTP/AVP 0\n", 488, "")
	code, err := Generate(readLadder(t, ladder), Options{SUT: []string{sut}})
	if err != nil {
		t.Fatal(err)
	}
	refused, bye := strings.Index(code, "488 Not Acceptable Here"), strings.Index(code, "alice -> sut  BYE")
	if refused < 0 || strings.Count(code, "alice.rtp:stop()") != 1 || strings.Index(code, "alice.rtp:stop()") < bye {
		t.Errorf("RTP must stop only before the BYE, not at the 488:\n%s", code)
	}
}

// A re-INVITE that turns audio off (port 0, as for T.38) stops RTP once
// the SUT answers.
func TestReinviteWithoutAudioStopsRTP(t *testing.T) {
	ladder := reinviteCall("m=audio 0 RTP/AVP 0\nm=image 40002 udptl t38\n", 200, "m=audio 0 RTP/AVP 0\nm=image 50002 udptl t38\n")
	code, err := Generate(readLadder(t, ladder), Options{SUT: []string{sut}})
	if err != nil {
		t.Fatal(err)
	}
	stop := strings.Index(code, "alice.rtp:stop()")
	answered, acked := strings.LastIndex(code, "sut -> alice  200 OK (INVITE)"), strings.LastIndex(code, "alice -> sut  ACK")
	if strings.Count(code, "alice.rtp:stop()") != 1 || stop < answered || stop > acked {
		t.Errorf("RTP must stop once, when the SUT accepts the offer without audio:\n%s", code)
	}
}

func TestExtract(t *testing.T) {
	msgs := Extract(readLadder(t, basicCall))
	var summaries []string
	for _, m := range msgs {
		summaries = append(summaries, m.SIP.Summary())
	}
	want := "INVITE sip:+33123456@10.0.0.2:5060|100 Trying (INVITE)|180 Ringing (INVITE)|200 OK (INVITE)|ACK sip:sut-c1@10.0.0.2:5060|BYE sip:sut-c1@10.0.0.2:5060|200 OK (BYE)"
	if got := strings.Join(summaries, "|"); got != want {
		t.Errorf("extracted %s\nwant      %s\n(the OPTIONS ping, RTP and the retransmitted 200 must be dropped)", got, want)
	}
}

func TestErrors(t *testing.T) {
	datagrams := readLadder(t, basicCall)
	for _, c := range []struct {
		sut  []string
		want string
	}{
		{nil, "--sut is required"},
		{[]string{"nowhere"}, "is not an IPv4"},
		{[]string{"10.0.0.9:5060"}, "no message goes to or from the SUT"},
	} {
		if _, err := Generate(datagrams, Options{SUT: c.sut}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("--sut %v: got %v, want an error containing %q", c.sut, err, c.want)
		}
	}
	if _, err := Generate(nil, Options{SUT: []string{sut}}); err == nil {
		t.Error("an empty capture must be an error")
	}
}

func TestHelpers(t *testing.T) {
	if got := replaceToken("sip:a@10.0.0.1;x=10.0.0.10 110.0.0.1 10.0.0.1", "10.0.0.1", "IP"); got != "sip:a@IP;x=10.0.0.10 110.0.0.1 IP" {
		t.Errorf("replaceToken: %q", got)
	}
	if got := longString("a]]b]"); got != "[=[\na]]b]]=]" {
		t.Errorf("longString: %q", got)
	}
	if got := luaQuote("a\"{}\r\n"); got != `"a\"\123\125\r\n"` {
		t.Errorf("luaQuote: %s", got)
	}
}
