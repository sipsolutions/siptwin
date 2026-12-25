package ua

import (
	"net/netip"

	"github.com/sipsolutions/siptwin/internal/sip"
)

// The reader answers OPTIONS pings outside dialogs, even while the script
// sleeps.

// autoAnswer returns the 200 OK the reader sends for an OPTIONS ping
// outside a dialog, or nil when m goes to the script.
func (u *UA) autoAnswer(m *sip.Message) *sip.Message {
	if !u.opts.AutoOptions || !m.IsRequest() || m.Method() != "OPTIONS" || m.ToTag() != "" {
		return nil
	}
	return sip.NewResponse(m, 200, "", u.optionsTag)
}

// answer sends the response the reader built for req.
func (u *UA) answer(req, resp *sip.Message, src netip.AddrPort) {
	resp.UpdateContentLength()
	at, err := u.transmit(resp.Bytes(), resp, src)
	if err != nil {
		return
	}
	u.event(Event{Time: at, Kind: AutoAnswered, Peer: src, Msg: req})
}
