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
	Want        []string      // statuses ("200") or methods ("BYE") to wait for, any of them
	Method      string        // the CSeq method a response must answer ("" for any)
	Transaction *sip.TxKey    // the request a response must answer, if set
	Skip        []string      // statuses ("180") or methods ("OPTIONS") to let through while waiting
	Timeout     time.Duration // how long to wait
	Optional    bool          // a timeout is not a failure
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
// Messages listed in spec.Skip and late responses to an earlier request
// of the same method are logged and skipped. Anything else fails the wait:
// the test is strict, as with sipp.
//
// The returned error describes a test failure, except ctx.Err() when the
// run is interrupted. When the failure is a message, Expect returns that
// message along with the error. When spec.Optional is set, a timeout
// returns no message (a nil Msg) and no error.
func (u *UA) Expect(ctx context.Context, spec Spec) (Incoming, error) {
	wait := u.newWait(spec.Timeout)
	defer wait.timer.Stop()
	for {
		r, ok, err := wait.next(ctx)
		switch {
		case err != nil:
			return Incoming{}, err
		case !ok && spec.Optional:
			return Incoming{}, nil
		case !ok:
			return Incoming{}, fmt.Errorf("expect %s: timeout after %d ms", spec, spec.Timeout.Milliseconds())
		}
		m := r.Msg
		if want := spec.Transaction; want != nil && !m.IsRequest() {
			got := m.TxKey()
			if got.CallID == want.CallID && got.Method == want.Method && got.CSeq < want.CSeq {
				u.taken(Skipped, r)
				continue
			}
			if got != *want {
				u.taken(Received, r)
				return r, fmt.Errorf("expect %s: unexpected %s for a different transaction", spec, m.Summary())
			}
		}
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
// messages are logged and ignored, as in Expect. A message already queued
// fails too, and the error says how long before the check it arrived,
// such as during another UA's wait.
//
// The returned error describes a test failure, except ctx.Err() when the
// run is interrupted.
func (u *UA) ExpectNone(ctx context.Context, d time.Duration) error {
	start := time.Now()
	wait := u.newWait(d)
	defer wait.timer.Stop()
	r, ok, err := wait.next(ctx)
	if err != nil || !ok {
		return err
	}
	u.taken(Received, r)
	if r.At.Before(start) {
		return fmt.Errorf("expect_none: unexpected %s, already received %d ms earlier", r.Msg.Summary(), start.Sub(r.At).Milliseconds())
	}
	return fmt.Errorf("expect_none: unexpected %s within %d ms", r.Msg.Summary(), d.Milliseconds())
}

// A wait sees messages already queued even with a zero timeout. Count
// them once so neither stray nor skipped messages extend the wait.
type inboxWait struct {
	ua     *UA
	queued int
	timer  *time.Timer
}

func (u *UA) newWait(d time.Duration) inboxWait {
	return inboxWait{ua: u, queued: len(u.inbox), timer: time.NewTimer(d)}
}

// next drops stray messages and returns the next message of the test.
// ok is false on timeout. Cancellation takes priority even while draining.
func (w *inboxWait) next(ctx context.Context) (r Incoming, ok bool, err error) {
	for {
		if err := ctx.Err(); err != nil {
			return Incoming{}, false, err
		}
		if w.queued > 0 {
			// Only the script reads the inbox during a wait.
			w.queued--
			r = <-w.ua.inbox
		} else {
			// A ready inbox must not win a select against an expired timer.
			select {
			case <-w.timer.C:
				return Incoming{}, false, nil
			default:
			}
			select {
			case <-ctx.Done():
				return Incoming{}, false, ctx.Err()
			case <-w.timer.C:
				return Incoming{}, false, nil
			case r = <-w.ua.inbox:
			}
		}
		if w.ua.accept(r) {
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
		u.requestSrc[r.Msg.TxKey()] = r.Src
	}
	if !r.Retransmitted {
		u.track(r.Msg, false, r.Src)
	}
}

// taken logs a message taken from the inbox.
func (u *UA) taken(kind EventKind, r Incoming) {
	u.event(Event{Time: r.At, Kind: kind, Peer: r.Src, Msg: r.Msg, Retransmitted: r.Retransmitted})
}
