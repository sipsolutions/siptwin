package runner

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/sipsolutions/siptwin/internal/sdp"
	"github.com/sipsolutions/siptwin/internal/ua"
)

// logger writes the test log. UAs' reader goroutines log too, so every
// write takes the mutex.
type logger struct {
	mu      sync.Mutex
	w       io.Writer
	verbose bool
}

func (l *logger) printf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(l.w, format, args...)
}

func clock(t time.Time) string {
	return t.Format("15:04:05.000")
}

// line logs free text, such as log() output.
func (l *logger) line(file, text string) {
	l.printf("%s %s  %s\n", clock(time.Now()), file, text)
}

// event logs one message, with the codecs of its SDP body if it has one:
//
//	12:00:01.120 uac  alice -> 10.0.0.2:5060  INVITE sip:bob@10.0.0.2 + SDP (PCMU,PCMA,telephone-event)
func (l *logger) event(file string, ev ua.Event) {
	arrow := "<-"
	if ev.Kind == ua.Sent {
		arrow = "->"
	}
	what := ev.Text
	if ev.Msg != nil {
		what = ev.Msg.Summary()
		if ev.Msg.HasSDP() {
			what += " + SDP (" + sdp.Parse(string(ev.Msg.Body)).Summary() + ")"
		}
	}
	if ev.Retransmitted {
		what += " (retransmission)"
	}
	switch ev.Kind {
	case ua.Skipped:
		what += " (skipped)"
	case ua.Stray:
		what += " (stray: not part of this test)"
	case ua.AutoAnswered:
		what += " (answered 200 automatically)"
	case ua.Retransmission:
		what = "WARN retransmission of " + what
	case ua.Dropped:
		what = "WARN message is not valid SIP: " + what
	case ua.Closed:
		if what != "" {
			what = "WARN connection closed: " + what
		} else {
			what = "connection closed"
		}
	}
	text := fmt.Sprintf("%s %s  %s %s %s  %s\n", clock(ev.Time), file, ev.UA, arrow, ev.Peer, what)
	if l.verbose && ev.Msg != nil && !ev.Retransmitted && (ev.Kind == ua.Sent || ev.Kind == ua.Received) {
		text += indent(ev.Msg.String())
	}
	l.printf("%s", text)
}

func indent(message string) string {
	var b strings.Builder
	for line := range strings.SplitSeq(strings.TrimRight(message, "\r\n"), "\n") {
		b.WriteString("    ")
		b.WriteString(strings.TrimRight(line, "\r"))
		b.WriteString("\n")
	}
	return b.String()
}

// result logs the outcome of one file:
//
//	PASS  call (2.31s)
//	FAIL  uas  tests/uas.lua:3: expect INVITE: timeout after 5000 ms
//	ERROR uac  tests/uac.lua:12: template {{ok:contact_uri()}}: 'ok' is nil
func (l *logger) result(file string, res Result) {
	switch res.Status {
	case Pass:
		l.printf("PASS  %s (%.2fs)\n", file, res.Duration.Seconds())
	case Fail:
		for _, f := range res.Failures {
			l.printf("FAIL  %s  %s: %s\n", file, f.Where, f.Msg)
		}
	case Error:
		l.printf("ERROR %s  %s\n", file, res.Err)
	}
}
