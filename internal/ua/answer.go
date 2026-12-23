package ua

import (
	"net/netip"
	"sync"

	"siptwin/internal/sip"
)

// The reader answers OPTIONS pings outside dialogs, even while the script
// sleeps. It also tracks the dialogs that DialogRequest and the cleanup use.

// dialog identifies a dialog by its Call-ID and both tags (RFC 3261 section 12).
type dialog struct {
	callID, local, remote string
}

// dialogOf returns the dialog of a message the UA sent or received. The
// UA's tag is in From when the UA is the client: when it sends a request
// or receives a response.
func dialogOf(m *sip.Message, sent bool) dialog {
	if m.IsRequest() == sent {
		return dialog{m.CallID(), m.FromTag(), m.ToTag()}
	}
	return dialog{m.CallID(), m.ToTag(), m.FromTag()}
}

// dialogs is shared by the script and the reader. Only the initial
// INVITE can open one. A successful re-INVITE or UPDATE can change
// either Contact while the dialog is active.
type dialogs struct {
	mu       sync.Mutex
	requests map[dialogTransaction]dialogRequest
	states   map[dialog]dialogState
}

type dialogTransaction struct {
	tx      sip.TxKey
	fromTag string
	sent    bool // direction of the request
}

type dialogRequest struct {
	toTag   string
	contact string
}

type dialogState struct {
	contact    string // the UA's Contact header for a re-INVITE
	target     string // the SUT's Contact URI for BYE
	localCSeq  int    // latest successful refresh sent by the UA
	remoteCSeq int    // latest successful refresh sent by the SUT
	ended      bool
}

func newDialogs() *dialogs {
	return &dialogs{
		requests: make(map[dialogTransaction]dialogRequest),
		states:   make(map[dialog]dialogState),
	}
}

// track matches each final response to the request that determined
// whether this is an initial INVITE or a request within a dialog.
func (ds *dialogs) track(m *sip.Message, sent bool) {
	_, method := m.CSeq()
	if method != "INVITE" && method != "UPDATE" && method != "BYE" {
		return
	}
	ds.mu.Lock()
	defer ds.mu.Unlock()
	key := dialogTransaction{m.TxKey(), m.FromTag(), m.IsRequest() == sent}
	if m.IsRequest() {
		ds.requests[key] = dialogRequest{m.ToTag(), m.Get("Contact")}
		return
	}
	req, ok := ds.requests[key]
	if !ok || m.StatusCode() < 200 || (req.toTag != "" && req.toTag != m.ToTag()) {
		return
	}
	// A forked INVITE can get several 2xx responses with different To tags.
	initial := method == "INVITE" && req.toTag == ""
	if !initial {
		delete(ds.requests, key)
	}
	d := dialogOf(m, sent)
	if method == "BYE" {
		ds.states[d] = dialogState{ended: true}
		return
	}
	if !is2xx(m) {
		return
	}
	state, seen := ds.states[d]
	if initial {
		if seen { // We already handled this fork, even if it has since ended.
			return
		}
	} else if !seen || state.ended {
		return
	}
	state.refresh(key, req.contact, m.Get("Contact"))
	ds.states[d] = state
}

// refresh keeps a late 2xx from undoing a newer target refresh. Each
// side numbers its own requests independently.
func (state *dialogState) refresh(req dialogTransaction, requestContact, responseContact string) {
	n := req.tx.CSeq
	local, remote := requestContact, responseContact
	if req.sent {
		if n < state.localCSeq {
			return
		}
		state.localCSeq = n
	} else {
		if n < state.remoteCSeq {
			return
		}
		state.remoteCSeq = n
		local, remote = responseContact, requestContact
	}
	if local != "" {
		state.contact = local
	}
	if uri := sip.AddrURI(remote); uri != "" {
		state.target = uri
	}
}

// active returns the dialog's Contacts and whether the dialog is active.
func (ds *dialogs) active(d dialog) (dialogState, bool) {
	ds.mu.Lock()
	defer ds.mu.Unlock()
	state, ok := ds.states[d]
	return state, ok && !state.ended
}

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
	at, err := u.transmit(resp.Bytes(), resp, src, false)
	if err != nil {
		return
	}
	u.event(Event{Time: at, Kind: AutoAnswered, Peer: src, Msg: req})
}
