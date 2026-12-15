package main

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"siptwin/internal/capture"
)

func runCLI(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestRunExitCodes(t *testing.T) {
	dir := t.TempDir()
	pass := filepath.Join(dir, "pass.lua")
	fail := filepath.Join(dir, "fail.lua")
	broken := filepath.Join(dir, "broken.lua")
	os.WriteFile(pass, []byte(`check(vars.sut == "10.0.0.2:5060", "vars")`), 0o644)
	os.WriteFile(fail, []byte(`check(false, "nope")`), 0o644)
	os.WriteFile(broken, []byte(`not lua`), 0o644)

	// Flags after file names work, and -v repeats.
	code, out, _ := runCLI("run", pass, "-v", "sut=10.0.0.2:5060", "--var", "x=1")
	if code != exitPass || !strings.Contains(out, "1 passed, 0 failed, 0 error(s)") {
		t.Errorf("pass: code %d\n%s", code, out)
	}
	if code, out, _ = runCLI("run", "-v", "sut=10.0.0.2:5060", pass, fail); code != exitFail {
		t.Errorf("fail: code %d\n%s", code, out)
	}
	if code, out, _ = runCLI("run", pass, fail, broken); code != exitError {
		t.Errorf("error: code %d\n%s", code, out)
	}
	if code, _, _ = runCLI("run", "-v", "novalue", pass); code != exitError {
		t.Errorf("a bad -v must be a usage error, got %d", code)
	}

	// A vars file sets vars, and -v wins over it.
	varsFile := filepath.Join(dir, "dev1.vars")
	os.WriteFile(varsFile, []byte("# dev1\n\nsut = 10.0.0.2:5060\r\nx=1\n"), 0o644)
	if code, out, _ = runCLI("run", "--vars", varsFile, pass); code != exitPass {
		t.Errorf("--vars: code %d\n%s", code, out)
	}
	if code, out, _ = runCLI("run", "--vars", varsFile, "-v", "sut=1.2.3.4:5060", pass); code != exitFail {
		t.Errorf("-v must win over --vars: code %d\n%s", code, out)
	}
	if code, _, _ = runCLI("run", "--vars", filepath.Join(dir, "missing.vars"), pass); code != exitError {
		t.Errorf("a missing vars file must be an error, got %d", code)
	}
	if code, _, _ = runCLI("run"); code != exitError {
		t.Errorf("no file: got %d", code)
	}
	if code, _, _ = runCLI("bogus"); code != exitError {
		t.Errorf("unknown command: got %d", code)
	}
	if code, _, _ = runCLI("run", "--help"); code != exitPass {
		t.Errorf("--help: got %d", code)
	}
}

func TestRunTimeout(t *testing.T) {
	slow := filepath.Join(t.TempDir(), "slow.lua")
	os.WriteFile(slow, []byte(`sleep(10000)`), 0o644)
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

func TestRunWritesPcap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "out.pcap")
	example, _ := filepath.Abs("../../examples/call.lua")
	code, out, errOut := runCLI("run", "--pcap", path, example)
	if code != exitPass {
		t.Fatalf("code %d\n%s%s", code, out, errOut)
	}
	if info, err := os.Stat(path); err != nil || info.Size() < 10000 {
		t.Errorf("pcap: %v, %d bytes (SIP and 2 s of RTP expected)", err, info.Size())
	}
}

// A conflicting output must be rejected before the input is changed.
func checkOutputConflict(t *testing.T, input string, args ...string) {
	t.Helper()
	before, err := os.ReadFile(input)
	if err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(args...)
	if code != exitError || !strings.Contains(stderr, "is the input") {
		t.Errorf("want a conflict error naming %s, got code %d, stderr %q", input, code, stderr)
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
	scenario := filepath.Join(dir, "test.lua")
	vars := filepath.Join(dir, "test.vars")
	for _, path := range []string{scenario, vars} {
		if err := os.WriteFile(path, []byte("x=1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	checkOutputConflict(t, scenario, "run", "--pcap", scenario, scenario)
	checkOutputConflict(t, vars, "run", "--pcap", vars, "--vars", vars, scenario)

	link := filepath.Join(dir, "capture.pcap")
	if err := os.Link(scenario, link); err != nil {
		t.Fatal(err)
	}
	checkOutputConflict(t, scenario, "run", "--pcap", link, scenario)
}

func TestGenProtectsCapture(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "call.pcap")
	w, err := capture.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	src := netip.MustParseAddrPort("192.0.2.1:5060")
	dst := netip.MustParseAddrPort("192.0.2.2:5060")
	w.Tap(time.Now(), src, dst, []byte("INVITE sip:bob@192.0.2.2 SIP/2.0\r\nCall-ID: call\r\nCSeq: 1 INVITE\r\n\r\n"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	checkOutputConflict(t, path, "gen", "--sut", dst.String(), "-o", path, path)
	link := filepath.Join(dir, "alias.lua")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	checkOutputConflict(t, path, "gen", "--sut", dst.String(), "-o", link, path)

	// An existing output that is not an input is replaced.
	out := filepath.Join(dir, "call.lua")
	if err := os.WriteFile(out, []byte("old content"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCLI("gen", "--sut", dst.String(), "-o", out, path); code != exitPass {
		t.Fatalf("gen -o over an existing file: code %d, stderr %q", code, stderr)
	}
	if got, err := os.ReadFile(out); err != nil || !strings.HasPrefix(string(got), "-- generated by siptwin gen") {
		t.Errorf("output not replaced: %v, %q", err, got)
	}
}

func TestVersion(t *testing.T) {
	for _, flag := range []string{"-v", "--version"} {
		code, out, _ := runCLI(flag)
		if code != exitPass || !strings.HasPrefix(out, `{"revision":"`) || !strings.Contains(out, `,"date":"`) {
			t.Errorf("%s: code %d, output %q", flag, code, out)
		}
	}
}
