package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"

	"github.com/spf13/pflag"

	"github.com/sipsolutions/siptwin/internal/capture"
	"github.com/sipsolutions/siptwin/internal/gen"
	"github.com/sipsolutions/siptwin/internal/runner"
)

const (
	exitPass  = 0 // every file passed
	exitFail  = 1 // a file failed, none had an error
	exitError = 2 // a file had an error, or the command line was wrong
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitError
	}
	switch args[0] {
	case "run":
		return runCommand(args[1:], stdout, stderr)
	case "gen":
		return genCommand(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		usage(stdout)
		return exitPass
	case "-v", "--version":
		printVersion(stdout)
		return exitPass
	}
	fmt.Fprintf(stderr, "siptwin: unknown command %q\n\n", args[0])
	usage(stderr)
	return exitError
}

func usage(w io.Writer) {
	fmt.Fprint(w, `siptwin runs SIP test scenarios written in Lua.

Usage:
  siptwin run [flags] file.lua...     run scenarios, one after another
  siptwin gen [flags] capture.pcap    write the scenario of a captured call
  siptwin -v, --version               print the version and commit date

Run "siptwin run --help" or "siptwin gen --help" for the flags.
`)
}

// printVersion prints the module version and commit date stamped by the go
// command. The version is the tag, or is made up from the commit when it has
// no tag. The date is empty when the binary was not built from a git checkout.
func printVersion(w io.Writer) {
	var version, date string
	if bi, ok := debug.ReadBuildInfo(); ok {
		version = bi.Main.Version
		for _, s := range bi.Settings {
			if s.Key == "vcs.time" {
				date = s.Value
				break
			}
		}
	}
	fmt.Fprintf(w, "{\"version\":%q,\"date\":%q}\n", version, date)
}

// parseFlags parses a subcommand's flags; flags may come before, between
// or after the other arguments. ok is false when the command must stop
// with code.
func parseFlags(fs *pflag.FlagSet, args []string, stderr io.Writer) (code int, ok bool) {
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return exitPass, false
		}
		fmt.Fprintf(stderr, "%s: %v\nUsage of %s:\n", fs.Name(), err, fs.Name())
		fs.PrintDefaults()
		return exitError, false
	}
	return 0, true
}

func runCommand(args []string, stdout, stderr io.Writer) int {
	fs := pflag.NewFlagSet("siptwin run", pflag.ContinueOnError)
	vars := fs.StringArrayP("var", "v", nil, "set vars.key in scenarios (key=value); repeatable")
	varsPath := fs.String("vars", "", "read vars from a file of key=value lines; -v overrides them")
	pcapPath := fs.String("pcap", "", "write all SIP and RTP traffic to this pcap file")
	verbose := fs.Bool("verbose", false, "log full messages, not only their first line")
	timeout := fs.Duration("timeout", 0, "stop the run after this long, such as 90s or 10m (default: no limit)")
	if code, ok := parseFlags(fs, args, stderr); !ok {
		return code
	}
	files := fs.Args()
	if len(files) == 0 {
		fmt.Fprintln(stderr, "siptwin run: no scenario file")
		return exitError
	}
	varMap, err := loadVars(*varsPath, *vars)
	if err != nil {
		fmt.Fprintln(stderr, "siptwin run:", err)
		return exitError
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *timeout)
		defer cancel()
	}

	opts := runner.Options{Vars: varMap, Log: stdout, Verbose: *verbose}
	var pcap *capture.Writer
	if *pcapPath != "" {
		if err = checkOutput(*pcapPath, append([]string{*varsPath}, files...)...); err != nil {
			fmt.Fprintln(stderr, "siptwin run:", err)
			return exitError
		}
		if pcap, err = capture.Create(*pcapPath); err != nil {
			fmt.Fprintln(stderr, "siptwin run:", err)
			return exitError
		}
		opts.TapUDP, opts.TapTCP = pcap.TapUDP, pcap.TapTCP
	}

	r := runner.New(opts)
	var passed, failed, errored, notRun int
	for i, file := range files {
		if ctx.Err() != nil {
			notRun = len(files) - i
			break
		}
		switch r.Run(ctx, file).Status {
		case runner.Pass:
			passed++
		case runner.Fail:
			failed++
		default:
			errored++
		}
	}
	summary := fmt.Sprintf("%d passed, %d failed, %d error(s)", passed, failed, errored)
	if notRun > 0 {
		summary += fmt.Sprintf(", %d not run", notRun)
	}
	fmt.Fprintln(stdout, summary)

	if pcap != nil {
		if err := pcap.Close(); err != nil {
			fmt.Fprintln(stderr, "siptwin run: pcap:", err)
			errored++
		}
	}
	switch {
	case errored > 0 || notRun > 0:
		return exitError
	case failed > 0:
		return exitFail
	}
	return exitPass
}

// loadVars reads the key=value lines of the vars file at path, if any,
// then the -v values, which win. Blank lines and lines that start with #
// are skipped.
func loadVars(path string, list []string) (map[string]string, error) {
	if path != "" {
		data, err := os.ReadFile(path) // #nosec G304 -- the path is the user's --vars argument
		if err != nil {
			return nil, err
		}
		var lines []string
		for line := range strings.Lines(string(data)) {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				lines = append(lines, line)
			}
		}
		list = append(lines, list...)
	}
	return parseVars(list)
}

// parseVars turns ["sut=10.0.0.2:5060"] into {"sut": "10.0.0.2:5060"}.
// Spaces around the key and the value are dropped.
func parseVars(list []string) (map[string]string, error) {
	vars := map[string]string{}
	for _, kv := range list {
		key, value, ok := strings.Cut(kv, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if !ok || key == "" {
			return nil, fmt.Errorf("var %q: want key=value", kv)
		}
		vars[key] = value
	}
	return vars, nil
}

func genCommand(args []string, stdout, stderr io.Writer) int {
	fs := pflag.NewFlagSet("siptwin gen", pflag.ContinueOnError)
	sut := fs.StringSlice("sut", nil, "SUT addresses in the capture (required); comma-separated:\n"+
		"ip[:port]; ip alone matches all its ports")
	out := fs.StringP("out", "o", "", "base name of the output: the scenario goes to BASE.lua\n"+
		"(default: standard output)")
	media := fs.BoolP("media", "m", false, "also save the captured RTP of each UA as BASE_UA_rtp.pcap,\n"+
		"for the scenario to send; needs -o (default: silence)")
	if code, ok := parseFlags(fs, args, stderr); !ok {
		return code
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "siptwin gen: want one capture file")
		return exitError
	}
	if err := generate(fs.Arg(0), *out, *media, gen.Options{SUT: *sut}, stdout); err != nil {
		fmt.Fprintln(stderr, "siptwin gen:", err)
		return exitError
	}
	return exitPass
}

// generate writes the scenario of the capture at path to base.lua, or to
// stdout when base is "", and with media the captured RTP it sends to
// base_<ua>_rtp.pcap. The media goes first, so that no scenario names
// missing media.
func generate(path, base string, media bool, opts gen.Options, stdout io.Writer) error {
	if media && base == "" {
		return errors.New("-m needs -o, whose base name the media files take")
	}
	datagrams, err := capture.ReadUDP(path)
	if err != nil {
		return err
	}
	base = strings.TrimSuffix(base, ".lua")
	opts.Source = filepath.Base(path)
	if media {
		opts.Media = filepath.Base(base)
	}
	code, files, err := gen.Generate(datagrams, opts)
	if err != nil {
		return err
	}
	if base == "" {
		_, err = io.WriteString(stdout, code)
		return err
	}
	out := base + ".lua"
	outputs := []string{out}
	for name := range files {
		outputs = append(outputs, filepath.Join(filepath.Dir(base), name))
	}
	for _, file := range outputs {
		if err := checkOutput(file, path); err != nil {
			return err
		}
	}
	for name, datagrams := range files {
		if err := capture.Write(filepath.Join(filepath.Dir(base), name), datagrams); err != nil {
			return err
		}
	}
	return os.WriteFile(out, []byte(code), 0o644) // #nosec G306 -- a scenario is source code, meant to be shared
}

// checkOutput refuses an output file that is one of the inputs under any
// name (a symlink or a hard link), so that writing it cannot destroy one.
func checkOutput(out string, inputs ...string) error {
	outInfo, err := os.Stat(out)
	if err != nil {
		return nil // no file yet, nothing to destroy
	}
	for _, in := range inputs {
		if inInfo, err := os.Stat(in); err == nil && os.SameFile(outInfo, inInfo) {
			return fmt.Errorf("output file %q is the input %q", out, in)
		}
	}
	return nil
}
