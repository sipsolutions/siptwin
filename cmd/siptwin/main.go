// Command siptwin runs SIP test scenarios written in Lua, and generates
// scenarios from captures.
//
//	siptwin run [flags] file.lua...
//	siptwin gen [flags] capture.pcap
//	siptwin -v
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

	"siptwin/internal/capture"
	"siptwin/internal/gen"
	"siptwin/internal/runner"
)

// Exit codes.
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
  siptwin -v, --version               print the vcs revision and commit date

Run "siptwin run --help" or "siptwin gen --help" for the flags.
`)
}

// printVersion prints the vcs revision and commit date stamped by go build.
// Both are empty when the binary was not built from a git checkout.
func printVersion(w io.Writer) {
	var revision, date, modified string
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				revision = s.Value
			case "vcs.time":
				date = s.Value
			case "vcs.modified":
				if s.Value == "true" {
					modified = "-dirty"
				}
			}
		}
	}
	fmt.Fprintf(w, "{\"revision\":%q,\"date\":%q}\n", revision+modified, date)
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
		return exitError, false
	}
	return 0, true
}

func runCommand(args []string, stdout, stderr io.Writer) int {
	fs := pflag.NewFlagSet("siptwin run", pflag.ContinueOnError)
	vars := fs.StringArrayP("var", "v", nil, "set vars.key in scenarios (key=value); repeatable")
	pcapPath := fs.String("pcap", "", "write all SIP and RTP traffic to this pcap file")
	verbose := fs.Bool("verbose", false, "log full messages, not only their first line")
	if code, ok := parseFlags(fs, args, stderr); !ok {
		return code
	}
	files := fs.Args()
	if len(files) == 0 {
		fmt.Fprintln(stderr, "siptwin run: no scenario file")
		return exitError
	}
	varMap, err := parseVars(*vars)
	if err != nil {
		fmt.Fprintln(stderr, "siptwin run:", err)
		return exitError
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	opts := runner.Options{Vars: varMap, Log: stdout, Verbose: *verbose}
	var pcap *capture.Writer
	if *pcapPath != "" {
		if pcap, err = capture.Create(*pcapPath); err != nil {
			fmt.Fprintln(stderr, "siptwin run:", err)
			return exitError
		}
		opts.Tap = pcap.Tap
	}

	r := runner.New(opts)
	var passed, failed, errored int
	for _, file := range files {
		if ctx.Err() != nil {
			break
		}
		res, err := r.Run(ctx, file)
		switch {
		case err != nil:
			fmt.Fprintf(stdout, "ERROR %s  %v\n", file, err)
			errored++
		case res.Status == runner.Pass:
			passed++
		case res.Status == runner.Fail:
			failed++
		default:
			errored++
		}
	}
	fmt.Fprintf(stdout, "%d passed, %d failed, %d error(s)\n", passed, failed, errored)

	if pcap != nil {
		if err := pcap.Close(); err != nil {
			fmt.Fprintln(stderr, "siptwin run: pcap:", err)
			errored++
		}
	}
	switch {
	case errored > 0:
		return exitError
	case failed > 0:
		return exitFail
	}
	return exitPass
}

// parseVars turns ["sut=10.0.0.2:5060"] into {"sut": "10.0.0.2:5060"}.
func parseVars(list []string) (map[string]string, error) {
	vars := map[string]string{}
	for _, kv := range list {
		key, value, ok := strings.Cut(kv, "=")
		if !ok || key == "" {
			return nil, fmt.Errorf("-v %q: want key=value", kv)
		}
		vars[key] = value
	}
	return vars, nil
}

func genCommand(args []string, stdout, stderr io.Writer) int {
	fs := pflag.NewFlagSet("siptwin gen", pflag.ContinueOnError)
	sut := fs.StringSlice("sut", nil, "the SUT's addresses in the capture: ip:port, or ip for any port; comma-separated (required)")
	vars := fs.StringArrayP("var", "v", nil, "replay address used by default instead of the capture's (a=ip:port for alice, sa=ip:port for the SUT address alice talks to, b and sb for bob, or sut=ip:port for every SUT address); repeatable")
	out := fs.StringP("out", "o", "", "output file (default: standard output)")
	if code, ok := parseFlags(fs, args, stderr); !ok {
		return code
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "siptwin gen: want one capture file")
		return exitError
	}
	replay, err := parseVars(*vars)
	if err != nil {
		fmt.Fprintln(stderr, "siptwin gen:", err)
		return exitError
	}
	if err := generate(fs.Arg(0), *out, gen.Options{SUT: *sut, Replay: replay}, stdout); err != nil {
		fmt.Fprintln(stderr, "siptwin gen:", err)
		return exitError
	}
	return exitPass
}

// generate writes the scenario of the capture at path to out, or to stdout
// when out is "".
func generate(path, out string, opts gen.Options, stdout io.Writer) error {
	datagrams, err := capture.ReadUDP(path)
	if err != nil {
		return err
	}
	opts.Source = filepath.Base(path)
	code, err := gen.Generate(datagrams, opts)
	if err != nil {
		return err
	}
	if out == "" {
		_, err = io.WriteString(stdout, code)
		return err
	}
	return os.WriteFile(out, []byte(code), 0o644) // #nosec G306 -- a scenario is source code, meant to be shared
}
