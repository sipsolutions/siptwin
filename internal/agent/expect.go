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
// run is interrupted.
func (a *Agent) Expect(ctx context.Context, spec Spec) (Incoming, error) {
	timer := time.NewTimer(spec.Timeout)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return Incoming{}, ctx.Err()
		case <-timer.C:
			return Incoming{}, fmt.Errorf("expect %s: timeout after %d ms", spec, spec.Timeout.Milliseconds())
		case r := <-a.inbox:
			m := r.Msg
			if a.isStray(m) {
				a.event(Event{Time: r.At, Kind: Stray, Peer: r.Src, Msg: m})
				continue
			}
			a.remember(r)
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
