package ua

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"siptwin/internal/sip"
)

// Spec says which messages a test waits for.
type Spec struct {
	Want    []string      // statuses ("200") or methods ("BYE") to wait for, any of them
	Method  string        // the CSeq method a response must answer ("" for any)
	Skip    []string      // statuses ("180") or methods ("OPTIONS") to let through while waiting
	Timeout time.Duration // how long to wait
}

// String returns the alternatives in the script's order, such as
// "200 or 486 (INVITE)".
func (s Spec) String() string {
	text := strings.Join(s.Want, " or ")
	if s.Method != "" {
		text += " (" + s.Method + ")"
	}
	return text
}

func (s Spec) matches(m *sip.Message) bool {
	if !slices.Contains(s.Want, key(m)) {
		return false
	}
	_, method := m.CSeq()
	return m.IsRequest() || s.Method == "" || method == s.Method
}

func (s Spec) skips(m *sip.Message) bool {
	return slices.Contains(s.Skip, key(m))
}

// key is how Want and Skip name a message: its method for a request, its
// status for a response.
func key(m *sip.Message) string {
	if m.IsRequest() {
		return m.Method()
	}
	return strconv.Itoa(m.StatusCode())
}

// Expect waits for one of the messages spec describes and returns it.
//
// Messages that don't belong to the test (stray) are logged and ignored.
// Messages listed in spec.Skip are logged and let through. Anything else
// fails the wait: the test is strict, as with sipp.
//
// The returned error describes a test failure, except ctx.Err() when the
// run is interrupted. When the failure is a message, Expect returns that
// message along with the error.
func (u *UA) Expect(ctx context.Context, spec Spec) (Incoming, error) {
	timer := time.NewTimer(spec.Timeout)
	defer timer.Stop()
	for {
		r, ok, err := u.next(ctx, timer.C)
		switch {
		case err != nil:
			return Incoming{}, err
		case !ok:
			return Incoming{}, fmt.Errorf("expect %s: timeout after %d ms", spec, spec.Timeout.Milliseconds())
		}
		m := r.Msg
		switch {
		case spec.matches(m):
			u.taken(Received, r)
			return r, nil
		case spec.skips(m):
			u.taken(Skipped, r)
			if code := m.StatusCode(); code > 100 && code < 200 && m.Requires("100rel") {
				return r, fmt.Errorf("expect %s: skipped %s requires 100rel, so the SUT waits for a PRACK: expect it instead of skipping it", spec, m.Summary())
			}
		default:
			u.taken(Received, r)
			return r, fmt.Errorf("expect %s: unexpected %s", spec, m.Summary())
		}
	}
}

// ExpectNone checks that no message of the test arrives for d. Stray
// messages are logged and ignored, as in Expect.
//
// The returned error describes a test failure, except ctx.Err() when the
// run is interrupted.
func (u *UA) ExpectNone(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	r, ok, err := u.next(ctx, timer.C)
	if err != nil || !ok {
		return err
	}
	u.taken(Received, r)
	return fmt.Errorf("expect_none: unexpected %s within %d ms", r.Msg.Summary(), d.Milliseconds())
}

// next returns the next message of the test. Stray messages are logged
// and dropped. ok is false when deadline fires first. A message already
// in the inbox is returned even when deadline has fired.
func (u *UA) next(ctx context.Context, deadline <-chan time.Time) (r Incoming, ok bool, err error) {
	for {
		select {
		case r = <-u.inbox:
		default:
			select {
			case <-ctx.Done():
				return Incoming{}, false, ctx.Err()
			case <-deadline:
				return Incoming{}, false, nil
			case r = <-u.inbox:
			}
		}
		if u.accept(r) {
			return r, true, nil
		}
	}
}

// accept logs and drops stray messages and remembers those of this test.
func (u *UA) accept(r Incoming) bool {
	if u.isStray(r.Msg) {
		u.taken(Stray, r)
		return false
	}
	u.remember(r)
	return true
}

// isStray reports whether a message is not part of this test: late
// traffic from an earlier test file or run, or from a call this test never
// saw.
func (u *UA) isStray(m *sip.Message) bool {
	callID := m.CallID()
	switch {
	case u.opts.OldCallIDs[callID]:
		return true
	case u.known[callID]:
		return false
	case m.IsRequest() && m.Method() == "CANCEL":
		// A CANCEL has the Call-ID of the INVITE it cancels, and this UA
		// never saw that INVITE: a late CANCEL from an earlier run, sent by
		// a SUT still holding that call.
		return true
	default:
		// Any other request without a To tag starts something new.
		return !(m.IsRequest() && m.ToTag() == "")
	}
}

// remember records what later sends need: the Call-ID, where each
// request came from so its responses go back there, and the state of the
// calls, which a copy of a message does not change.
func (u *UA) remember(r Incoming) {
	u.known[r.Msg.CallID()] = true
	if r.Msg.IsRequest() {
		u.requestSrc[requestKey(r.Msg)] = r.Src
	}
	if !r.Retransmitted {
		u.track(r.Msg, false, r.Src)
	}
}

// taken logs a message taken from the inbox.
func (u *UA) taken(kind EventKind, r Incoming) {
	u.event(Event{Time: r.At, Kind: kind, Peer: r.Src, Msg: r.Msg, Retransmitted: r.Retransmitted})
}
