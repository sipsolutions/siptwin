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
			"alice:ack(alice_invite, alice_200_invite,",
			`local_sdp = alice_ack.sdp, send = "silence" }`,
			"sleep(1000)", "alice.rtp:stop()",
			"alice:expect_none(500)",
		}},
		{"captured RTP", basicCall, Options{SUT: []string{sut}, Media: "call"}, []string{
			"-- alice sends call_alice_rtp.pcap beside this file: the RTP it sent in the\n-- capture, as it was and at its times.",
			`local_sdp = alice_invite.sdp, send = "call_alice_rtp.pcap" }`,
		}},
		{"offer in reliable 183", prackAnswer, Options{SUT: []string{sut}}, []string{
			`RAck: {{alice_183_invite:header("RSeq")}} {{alice_183_invite.cseq}} INVITE`,
			"remote_sdp = alice_183_invite.sdp", "local_sdp = alice_prack.sdp",
			"alice.rtp:stop()",
		}},
		{"answer in PRACK", prackAnswer, Options{SUT: []string{alice}}, []string{
			"remote_sdp = alice_prack.sdp", "local_sdp = alice_183_invite.sdp",
		}},
		{"captured addresses and received headers", twoLegs, Options{SUT: []string{"10.0.0.2"}}, []string{
			"alice waits, the others check what came meanwhile\nalice:expect_none(500)\nbob:expect_none(0)\n",
			`bind = vars.a or "10.0.0.1:5060"`,
			`remote = vars.sb or vars.sut or "10.0.0.2:5080"`,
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
			got, _, err := Generate(ladderDatagrams(tt.ladder), tt.opts)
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

// TestMedia checks the media file of gen -m: the datagrams alice sent
// from the audio address of her SDP, as captured, from her first
// rtp:start on, and none without -m.
func TestMedia(t *testing.T) {
	datagrams := ladderDatagrams(basicCall)
	_, files, err := Generate(datagrams, Options{SUT: []string{sut}, Media: "call"})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, d := range files["call_alice_rtp.pcap"] {
		got = append(got, string(d.Payload))
	}
	if want := []string{aliceRTP1, aliceRTP2}; len(files) != 1 || !slices.Equal(got, want) {
		t.Errorf("%d files, alice's holding %q, want %q", len(files), got, want)
	}
	if _, files, _ := Generate(datagrams, Options{SUT: []string{sut}}); len(files) != 0 {
		t.Errorf("%d media files without Media", len(files))
	}
}

func TestExtract(t *testing.T) {
	msgs := Extract(ladderDatagrams(basicCall))
	var frames []int
	for _, m := range msgs {
		frames = append(frames, m.Frame)
	}
	want := []int{1, 2, 3, 6, 7, 11, 12}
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
		if _, _, err := Generate(datagrams, Options{SUT: c.sut}); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("--sut %v: got %v, want an error containing %q", c.sut, err, c.want)
		}
	}
	if _, _, err := Generate(nil, Options{SUT: []string{sut}}); err == nil {
		t.Error("an empty capture must be an error")
	}
}
