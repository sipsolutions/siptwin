package agent

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"time"

	"siptwin/internal/sip"
)

// Spec says which message a test waits for.
type Spec struct {
	Method  string        // a request method; for a response, the CSeq method it answers ("" for any)
	Status  int           // a response status, or 0 to wait for a request
	Skip    []string      // statuses ("180") or methods ("OPTIONS") to let through while waiting
	Timeout time.Duration // how long to wait
}

func (s Spec) String() string {
	switch {
	case s.Status == 0:
		return s.Method
	case s.Method == "":
		return strconv.Itoa(s.Status)
	default:
		return fmt.Sprintf("%d (%s)", s.Status, s.Method)
	}
}

func (s Spec) matches(m *sip.Message) bool {
	if s.Status == 0 {
		return m.IsRequest() && m.Method() == s.Method
	}
	_, method := m.CSeq()
	return m.StatusCode() == s.Status && (s.Method == "" || method == s.Method)
}

func (s Spec) skips(m *sip.Message) bool {
	if m.IsRequest() {
		return slices.Contains(s.Skip, m.Method())
	}
	return slices.Contains(s.Skip, strconv.Itoa(m.StatusCode()))
}

// Expect waits for the message spec describes and returns it.
//
// Messages that don't belong to the test (stray) are logged and ignored.
// Messages listed in spec.Skip are logged and let through. Anything else
// fails the wait: the test is strict, as with sipp.
//
// The returned error describes a test failure, except ctx.Err() when the
// run is interrupted. When the failure is a message, Expect returns that
// message along with the error.
func (a *Agent) Expect(ctx context.Context, spec Spec) (Incoming, error) {
	timer := time.NewTimer(spec.Timeout)
	defer timer.Stop()
	for {
		r, ok, err := a.next(ctx, timer.C)
		switch {
		case err != nil:
			return Incoming{}, err
		case !ok:
			return Incoming{}, fmt.Errorf("expect %s: timeout after %d ms", spec, spec.Timeout.Milliseconds())
		}
		m := r.Msg
		switch {
		case spec.matches(m):
			a.event(Event{Time: r.At, Kind: Received, Peer: r.Src, Msg: m})
			return r, nil
		case spec.skips(m):
			a.event(Event{Time: r.At, Kind: Skipped, Peer: r.Src, Msg: m})
			if code := m.StatusCode(); code > 100 && code < 200 && m.Requires("100rel") {
				return r, fmt.Errorf("expect %s: skipped %s requires 100rel, so the SUT waits for a PRACK: expect it instead of skipping it", spec, m.Summary())
			}
		default:
			a.event(Event{Time: r.At, Kind: Received, Peer: r.Src, Msg: m})
			return r, fmt.Errorf("expect %s: unexpected %s", spec, m.Summary())
		}
	}
}

// ExpectNone checks that no message of the test arrives for d. Stray
// messages are logged and ignored, as in Expect.
//
// The returned error describes a test failure, except ctx.Err() when the
// run is interrupted.
func (a *Agent) ExpectNone(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	r, ok, err := a.next(ctx, timer.C)
	if err != nil || !ok {
		return err
	}
	a.event(Event{Time: r.At, Kind: Received, Peer: r.Src, Msg: r.Msg})
	return fmt.Errorf("expect_none: unexpected %s within %d ms", r.Msg.Summary(), d.Milliseconds())
}

// next returns the next message of the test. Stray messages are logged
// and dropped. ok is false when deadline fires first. A message already
// in the inbox is returned even when deadline has fired.
func (a *Agent) next(ctx context.Context, deadline <-chan time.Time) (r Incoming, ok bool, err error) {
	for {
		select {
		case r = <-a.inbox:
		default:
			select {
			case <-ctx.Done():
				return Incoming{}, false, ctx.Err()
			case <-deadline:
				return Incoming{}, false, nil
			case r = <-a.inbox:
			}
		}
		if a.isStray(r.Msg) {
			a.event(Event{Time: r.At, Kind: Stray, Peer: r.Src, Msg: r.Msg})
			continue
		}
		a.remember(r)
		return r, true, nil
	}
}

// isStray reports whether a message is not part of this test: late
// traffic from an earlier test file or run, or from a call this test never
// saw.
func (a *Agent) isStray(m *sip.Message) bool {
	callID := m.CallID()
	switch {
	case a.opts.OldCallIDs[callID]:
		return true
	case a.known[callID]:
		return false
	case m.IsRequest() && m.Method() == "CANCEL":
		// A CANCEL has the Call-ID of the INVITE it cancels, and this agent
		// never saw that INVITE: a late CANCEL from an earlier run, sent by
		// a SUT still holding that call.
		return true
	default:
		// Any other request without a To tag starts something new.
		return !(m.IsRequest() && m.ToTag() == "")
	}
}

// remember records what later sends need: the Call-ID, and where each
// request came from so its responses go back there.
func (a *Agent) remember(r Incoming) {
	a.known[r.Msg.CallID()] = true
	if r.Msg.IsRequest() {
		a.requestSrc[requestKey(r.Msg)] = r.Src
	}
}
