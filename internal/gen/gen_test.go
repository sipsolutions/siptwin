package gen

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	lua "github.com/yuin/gopher-lua"

	"siptwin/internal/capture"
)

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

func ladderDatagrams(ladder []packet) []capture.Datagram {
	datagrams := make([]capture.Datagram, len(ladder))
	for i, p := range ladder {
		datagrams[i] = capture.Datagram{
			Frame:   i + 1,
			Time:    captureStart.Add(time.Duration(p.ms) * time.Millisecond),
			Src:     netip.MustParseAddrPort(p.src),
			Dst:     netip.MustParseAddrPort(p.dst),
			Payload: wire(p.text),
		}
	}
	return datagrams
}

func TestGenerate(t *testing.T) {
	for _, tt := range []struct {
		name   string
		ladder []packet
		opts   Options
		want   []string
	}{
		{"late offer", lateOffer, Options{SUT: []string{sut}}, []string{
			"alice:ack(alice_invite, alice_200_invite, {\n  sdp = ",
			`alice.rtp:start { to = alice_200_invite.sdp, local_sdp = alice_ack.sdp, send = "silence" }`,
			"sleep(1000)\nalice.rtp:stop()",
			"alice:expect_none(500)",
		}},
		{"offer in reliable 183", prackAnswer, Options{SUT: []string{sut}}, []string{
			`RAck: {{alice_183_invite:header("RSeq")}} {{alice_183_invite.cseq}} INVITE`,
			`alice.rtp:start { to = alice_183_invite.sdp, local_sdp = alice_prack.sdp, send = "silence" }`,
			"alice:expect { 486, method = \"INVITE\" }\nalice.rtp:stop()",
		}},
		{"answer in PRACK", prackAnswer, Options{SUT: []string{alice}}, []string{
			"alice_prack = alice:expect(\"PRACK\")\nalice.rtp:start { to = alice_prack.sdp, local_sdp = alice_183_invite.sdp, send = \"silence\" }",
		}},
		{"replay addresses and received headers", twoLegs, Options{
			SUT: []string{"10.0.0.2"}, Replay: map[string]string{
				"a": "192.0.2.1:5061", "sut": "192.0.2.2", "sb": "192.0.2.2:5080",
			},
		}, []string{
			`bind = vars.a or "192.0.2.1:5061"`,
			`remote = vars.sa or vars.sut or "192.0.2.2:5060"`,
			`remote = vars.sb or vars.sut or "192.0.2.2:5080"`,
			`X-Call-Ref: {{bob_invite:header("X-Call-Ref")}}`,
			`BYE {{bob_invite:contact_uri()}} SIP/2.0`,
		}},
		{"digest challenge and PRACK", authenticatedCall, Options{SUT: []string{sut}}, []string{
			"Proxy-Authorization: " + edgeCredentials,
			`alice_invite_2:authorize(alice_407_invite, "alice", vars.password)`,
			`RAck: {{alice_183_invite:header("RSeq")}} {{alice_183_invite.cseq}} INVITE`,
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Generate(ladderDatagrams(tt.ladder), tt.opts)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range tt.want {
				if !strings.Contains(got, want) {
					t.Errorf("missing %q in generated scenario:\n%s", want, got)
				}
			}
			L := lua.NewState()
			defer L.Close()
			if _, err := L.LoadString(got); err != nil {
				t.Errorf("generated scenario is invalid Lua: %v\n%s", err, got)
			}
		})
	}
}

func TestGenerateDigestRealm(t *testing.T) {
	for _, c := range []struct {
		challenge, credentials string
		wantAuthorize          bool
	}{
		{`realm=""`, `realm=""`, true},
		{`realm`, `realm=""`, false},
		{`realm=""`, `realm=`, false},
	} {
		ladder := slices.Clone(authenticatedCall)
		for i := range ladder {
			realm := c.credentials
			if strings.Contains(ladder[i].text, "Proxy-Authenticate:") {
				realm = c.challenge
			}
			ladder[i].text = strings.ReplaceAll(ladder[i].text, `realm="sut.example"`, realm)
		}
		got, err := Generate(ladderDatagrams(ladder), Options{SUT: []string{sut}})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(got, ":authorize(") != c.wantAuthorize {
			t.Errorf("challenge %q, credentials %q: want authorize=%t", c.challenge, c.credentials, c.wantAuthorize)
		}
	}
}

func TestExtract(t *testing.T) {
	msgs := Extract(ladderDatagrams(basicCall))
	var frames []int
	for _, m := range msgs {
		frames = append(frames, m.Frame)
	}
	want := []int{1, 2, 3, 5, 6, 9, 10}
	if !slices.Equal(frames, want) {
		t.Errorf("extracted frames %v, want %v after filtering OPTIONS, RTP and retransmissions", frames, want)
	}
}

func TestErrors(t *testing.T) {
	datagrams := ladderDatagrams(basicCall)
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
