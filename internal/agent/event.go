package agent

import (
	"net/netip"
	"time"

	"siptwin/internal/sip"
)

// EventKind says what happened to a message.
type EventKind int

const (
	Sent           EventKind = iota // the agent sent a message
	Received                        // Expect returned the message, or failed on it
	Skipped                         // Expect let the message through (Spec.Skip)
	Stray                           // the message is not part of this test
	Retransmission                  // the message is a copy of one already received
	AutoAnswered                    // an OPTIONS was answered with 200 automatically
	Dropped                         // the datagram is not valid SIP
)

// Event is one line of the test log.
type Event struct {
	Time  time.Time
	Agent string
	Kind  EventKind
	Peer  netip.AddrPort // where the message went or came from
	Msg   *sip.Message   // nil for Dropped and for raw sends that are not valid SIP
	Text  string         // the reason for Dropped; the first line of a raw send
}
