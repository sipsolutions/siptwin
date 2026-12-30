package ua

import (
	"net/netip"
	"time"

	"github.com/sipsolutions/siptwin/internal/sip"
)

// EventKind says what happened to a message.
type EventKind int

const (
	Sent           EventKind = iota // the UA sent a message
	Received                        // Expect returned the message, or failed on it
	Skipped                         // Expect let the message through (Spec.Skip)
	Stray                           // the message is not part of this test
	Retransmission                  // the message is a copy of one already received, dropped
	AutoAnswered                    // the reader answered an OPTIONS ping with 200 (AutoOptions)
	Dropped                         // the message is not valid SIP
	Closed                          // a TCP or TLS connection ended, other than by Close
)

// Event is one line of the test log.
type Event struct {
	Time time.Time
	UA   string
	Kind EventKind
	Peer netip.AddrPort // where the message went or came from
	Msg  *sip.Message   // nil for Dropped, Closed and raw sends that are not valid SIP
	Text string         // the reason for Dropped, and for Closed unless normal; the first line of a raw send
	// Retransmitted marks a message the UA sent again, or a copy of a
	// received message that reached the script (AutoRetransmit off).
	Retransmitted bool
}
