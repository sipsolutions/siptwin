package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"

	"github.com/sipsolutions/siptwin/internal/capture"
	"github.com/sipsolutions/siptwin/internal/gen"
)

func runCLI(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func writeTestFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunExitCodes(t *testing.T) {
	dir := t.TempDir()
	pass := writeTestFile(t, dir, "pass.lua", "check(true)")
	fail := writeTestFile(t, dir, "fail.lua", `check(false, "nope")`)
	broken := writeTestFile(t, dir, "broken.lua", "not lua")
	for _, tt := range []struct {
		name    string
		files   []string
		code    int
		summary string
	}{
		{"pass", []string{pass}, exitPass, "1 passed, 0 failed, 0 error(s)"},
		{"fail", []string{fail, pass}, exitFail, "1 passed, 1 failed, 0 error(s)"},
		{"error", []string{broken, fail, pass}, exitError, "1 passed, 1 failed, 1 error(s)"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			code, out, stderr := runCLI(append([]string{"run"}, tt.files...)...)
			if code != tt.code || !strings.Contains(out, tt.summary) {
				t.Errorf("code %d, want %d and %q\n%s%s", code, tt.code, tt.summary, out, stderr)
			}
		})
	}
}

func TestRunVars(t *testing.T) {
	dir := t.TempDir()
	vars := writeTestFile(t, dir, "lab.vars", "# lab\n\nsut = 192.0.2.1:5060\nuser = alice\n")
	scenario := writeTestFile(t, dir, "vars.lua", `
check(vars.sut == "192.0.2.2:5060", "CLI overrides file")
check(vars.user == "alice", "keeps other file variables")
check(vars.password == "secret", "passes other CLI variables")
`)
	code, out, stderr := runCLI("run", "--vars", vars, "-v", "sut=192.0.2.2:5060", "-v", "password=secret", scenario)
	if code != exitPass {
		t.Fatalf("code %d\n%s%s", code, out, stderr)
	}
}

func TestRunTimeout(t *testing.T) {
	slow := writeTestFile(t, t.TempDir(), "slow.lua", "sleep(10000)")
	start := time.Now()
	code, out, _ := runCLI("run", "--timeout", "200ms", slow, slow)
	if code != exitError || !strings.Contains(out, "ERROR slow  run timeout") ||
		!strings.Contains(out, "0 passed, 0 failed, 1 error(s), 1 not run") {
		t.Errorf("code %d\n%s", code, out)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("took %v: the run must stop at the timeout", took)
	}
}

func TestRecordAndGenerate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "call.pcap")
	code, out, stderr := runCLI("run", "--pcap", path, "../../examples/call.lua")
	if code != exitPass {
		t.Fatalf("run code %d\n%s%s", code, out, stderr)
	}
	datagrams, err := capture.ReadUDP(path)
	if err != nil {
		t.Fatal(err)
	}
	messages := gen.Extract(datagrams)
	if len(messages) == 0 || messages[0].SIP.Method() != "INVITE" {
		t.Fatal("capture must start with the INVITE")
	}
	hasRTP := false
	for _, d := range datagrams {
		if len(d.Payload) > 12 && d.Payload[0]>>6 == 2 {
			hasRTP = true
			break
		}
	}
	if !hasRTP {
		t.Error("capture contains no RTP")
	}

	sut := messages[0].Dst.String()
	scenario := filepath.Join(dir, "generated.lua")
	code, _, stderr = runCLI("gen", "--sut", sut, "-o", scenario, path)
	if code != exitPass {
		t.Fatalf("gen code %d\n%s", code, stderr)
	}
	got, err := os.ReadFile(scenario)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"INVITE sip:", ":ack(", "BYE ", `expect { 200, method = "BYE" }`, `send = "silence"`} {
		if !bytes.Contains(got, []byte(want)) {
			t.Errorf("generated scenario is missing %q:\n%s", want, got)
		}
	}
	if err := os.Link(path, filepath.Join(dir, "linked.lua")); err != nil {
		t.Fatal(err)
	}
	checkOutputConflict(t, path, "gen", "--sut", sut, "-o", filepath.Join(dir, "linked"), path)

	code, _, stderr = runCLI("gen", "--sut", sut, "-m", "-o", filepath.Join(dir, "call"), path)
	if code != exitPass {
		t.Fatalf("gen -m code %d\n%s", code, stderr)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "call.lua")); err != nil || !bytes.Contains(got, []byte(`send = "call_A_rtp.pcap"`)) {
		t.Errorf("A must send call_A_rtp.pcap: %v\n%s", err, got)
	}
	if sent, err := capture.ReadUDP(filepath.Join(dir, "call_A_rtp.pcap")); err != nil || len(sent) == 0 || sent[0].Payload[0]>>6 != 2 {
		t.Errorf("gen -m must write A's RTP beside the scenario: %d datagrams, %v", len(sent), err)
	}
	code, _, stderr = runCLI("gen", "--sut", sut, "-m", path)
	if code != exitError || !strings.Contains(stderr, "-m needs -o") {
		t.Errorf("gen -m without -o: code %d, %q", code, stderr)
	}
	if err := os.Link(path, filepath.Join(dir, "media_A_rtp.pcap")); err != nil {
		t.Fatal(err)
	}
	checkOutputConflict(t, path, "gen", "--sut", sut, "-m", "-o", filepath.Join(dir, "media.lua"), path)
}

// TestRecordTCP checks that --pcap has the messages of a call over TCP, with
// sequence numbers that let a reader follow each connection.
func TestRecordTCP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "call.pcap")
	code, out, stderr := runCLI("run", "--pcap", path, "../../examples/tcp.lua")
	if code != exitPass {
		t.Fatalf("run code %d\n%s%s", code, out, stderr)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := pcapgo.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	sent := map[gopacket.Flow]string{}
	var all string
	for {
		data, _, err := r.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		tcp, ok := gopacket.NewPacket(data, r.LinkType(), gopacket.Default).Layer(layers.LayerTypeTCP).(*layers.TCP)
		if !ok {
			t.Fatal("a packet is not TCP")
		}
		flow := tcp.TransportFlow()
		if want := uint32(len(sent[flow]) + 1); tcp.Seq != want {
			t.Errorf("%v: sequence number %d, want %d", flow, tcp.Seq, want)
		}
		sent[flow] += string(tcp.Payload)
		all += string(tcp.Payload)
	}
	if !strings.HasPrefix(all, "INVITE ") || !strings.Contains(all, "BYE ") {
		t.Errorf("the capture must have the whole call:\n%s", all)
	}
}

func checkOutputConflict(t *testing.T, input string, args ...string) {
	t.Helper()
	before, err := os.ReadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(args...)
	if code != exitError || !strings.Contains(stderr, "is the input") {
		t.Errorf("want a conflict error, got code %d, stderr %q", code, stderr)
	}
	after, err := os.ReadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Errorf("input %s was overwritten", input)
	}
}

func TestRunProtectsInputs(t *testing.T) {
	dir := t.TempDir()
	scenario := writeTestFile(t, dir, "test.lua", "check(true)")
	vars := writeTestFile(t, dir, "test.vars", "x=1\n")
	checkOutputConflict(t, scenario, "run", "--pcap", scenario, scenario)
	checkOutputConflict(t, vars, "run", "--pcap", vars, "--vars", vars, scenario)
}

func TestVersion(t *testing.T) {
	code, out, _ := runCLI("--version")
	if code != exitPass || !strings.HasPrefix(out, `{"version":"`) || !strings.Contains(out, `,"date":"`) {
		t.Errorf("code %d, output %q", code, out)
	}
}
