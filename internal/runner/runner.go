// Package runner runs scenario files one after another and reports each
// as PASS, FAIL or ERROR. It can be used from the command line or from
// go test.
package runner

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	lua "github.com/yuin/gopher-lua"

	"github.com/sipsolutions/siptwin/internal/script"
	"github.com/sipsolutions/siptwin/internal/ua"
)

// Options configures a Runner.
type Options struct {
	Vars    map[string]string                   // the script's vars table
	Log     io.Writer                           // where log lines go; io.Discard when nil
	Verbose bool                                // log full messages, not only first lines
	TapUDP  script.Tap                          // captures SIP over UDP and RTP
	TapTCP  script.Tap                          // captures SIP over TCP and TLS, decrypted
	OnBind  func(netip.AddrPort) netip.AddrPort // may supply a peer once the SIP socket is bound
}

// Status is the outcome of one file.
type Status int

const (
	Pass  Status = iota
	Fail         // a check, expect or fail() failed
	Error        // the script itself is broken, or the run was interrupted or timed out
)

func (s Status) String() string {
	return [...]string{"PASS", "FAIL", "ERROR"}[s]
}

// Result is the outcome of one file.
type Result struct {
	File     string
	Status   Status
	Failures []script.Failure // test failures, for Fail
	Err      string           // the error, for Error
	Duration time.Duration
}

// Runner runs files one after another. It remembers the Call-IDs of the
// files it ran, so late messages of an earlier file are stray in later ones.
type Runner struct {
	opts       Options
	log        *logger
	oldCallIDs map[string]bool
}

func New(opts Options) *Runner {
	if opts.Log == nil {
		opts.Log = io.Discard
	}
	return &Runner{
		opts:       opts,
		log:        &logger{w: opts.Log, verbose: opts.Verbose},
		oldCallIDs: make(map[string]bool),
	}
}

// Run runs one file. A file that cannot be read is an Error.
func (r *Runner) Run(ctx context.Context, file string) Result {
	name := strings.TrimSuffix(filepath.Base(file), ".lua")
	start := time.Now()

	L := lua.NewState()
	defer L.Close()
	L.SetContext(ctx)
	env := &script.Env{
		Dir:        filepath.Dir(file),
		Vars:       r.opts.Vars,
		OldCallIDs: r.oldCallIDs,
		TapUDP:     r.opts.TapUDP,
		TapTCP:     r.opts.TapTCP,
		OnBind:     r.opts.OnBind,
		OnEvent:    func(ev ua.Event) { r.log.event(name, ev) },
		Log:        func(text string) { r.log.line(name, text) },
	}
	env.Open(ctx, L)
	err := L.DoFile(file)
	// A timeout or interruption during cleanup must not mask the script's failure.
	ctxErr := ctx.Err()
	if err != nil || len(env.Failures) > 0 {
		env.Hangup()
	}
	for _, id := range env.CallIDs() {
		r.oldCallIDs[id] = true
	}
	env.Close()

	res := Result{File: file, Failures: env.Failures, Duration: time.Since(start)}
	switch {
	case errors.Is(ctxErr, context.DeadlineExceeded):
		res.Status, res.Err = Error, "run timeout"
	case ctxErr != nil:
		res.Status, res.Err = Error, "interrupted"
	case err != nil && !env.IsStop(err):
		res.Status, res.Err = Error, errorText(err)
	case len(env.Failures) > 0:
		res.Status = Fail
	default:
		res.Status = Pass
	}
	r.log.result(name, res)
	return res
}

// errorText returns a Lua error without its stack traceback.
func errorText(err error) string {
	if apiErr, ok := errors.AsType[*lua.ApiError](err); ok && apiErr.Object != nil {
		return apiErr.Object.String()
	}
	return err.Error()
}
