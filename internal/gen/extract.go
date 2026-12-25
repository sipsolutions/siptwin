// Package gen turns a capture of one call into a siptwin scenario that
// plays every endpoint except the SUT.
//
// The pipeline is: extract the SIP messages (extract.go), decide who is an
// UA (roles.go), then write each message as Lua, where values that come
// from earlier messages become references (dataflow.go, media.go,
// generate.go).
package gen

import (
	"bytes"
	"net/netip"
	"time"

	"github.com/sipsolutions/siptwin/internal/capture"
	"github.com/sipsolutions/siptwin/internal/sip"
)

// Message is one SIP message of the capture.
type Message struct {
	Frame int
	Time  time.Time
	Src   netip.AddrPort
	Dst   netip.AddrPort
	SIP   *sip.Message
}

// Extract returns the SIP messages of the calls in a capture: datagrams
// that are not SIP are skipped (RTP, for instance), retransmissions are
// dropped, and only Call-IDs that contain an INVITE are kept, which drops
// OPTIONS pings and REGISTERs.
func Extract(datagrams []capture.Datagram) []Message {
	dups := sip.NewDupFilter()
	calls := map[string]bool{}
	var all []Message
	for _, d := range datagrams {
		if len(bytes.TrimSpace(d.Payload)) == 0 {
			continue
		}
		m, err := sip.Parse(d.Payload)
		if err != nil || dups.Seen(d.Src.String(), d.Payload) {
			continue
		}
		if m.Method() == "INVITE" {
			calls[m.CallID()] = true
		}
		all = append(all, Message{Frame: d.Frame, Time: d.Time, Src: d.Src, Dst: d.Dst, SIP: m})
	}
	var out []Message
	for _, m := range all {
		if calls[m.SIP.CallID()] {
			out = append(out, m)
		}
	}
	return out
}
