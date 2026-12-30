package ua

import (
	"bytes"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sipsolutions/siptwin/internal/sip"
)

// Retransmissions (RFC 3261 section 17), when Options.AutoRetransmit is
// set:
//   - a request the UA sends, other than ACK, is sent again after T1, 2*T1,
//     4*T1... until its response comes: any response for an INVITE, a final
//     one for other requests, whose interval stops growing at T2 and is T2
//     once a provisional response came (section 17.1.2.2);
//   - a final response the UA sends to an INVITE is sent again, T1 doubling
//     up to T2, until its ACK comes;
//   - a reliable provisional response the UA sends to an INVITE is sent
//     again, T1 doubling without a cap, until its PRACK comes or the UA
//     sends a final response to the INVITE (RFC 3262 section 3);
//   - a copy of a request the UA answered gets its last response again, and
//     a copy of a final response the UA acknowledged gets its ACK again.
//
// Every repeat gives up after 64*T1, as timers B, F and H do.
//
// TCP and TLS lose no message, so a request or a failure response is sent once
// (sections 17.1.1.2, 17.1.2.2 and 17.2.1). A 2xx to an INVITE and a
// reliable provisional response still repeat: a hop beyond the connection
// may use UDP (section 13.3.1.4).
//
// A copy is a message byte-identical to one received from the same source.

// Keep replies to identical requests from different peers separate.
type responseKey struct {
	transaction sip.TxKey
	peer        netip.AddrPort
}

// A 2xx and its ACK share a dialog and CSeq number, but have different
// branches. For a failed INVITE the ACK also shares the INVITE's branch.
type ackKey struct {
	callID  string
	cseq    int
	fromTag string
	toTag   string
	branch  string
}

func ackKeyFor(m *sip.Message) ackKey {
	n, _ := m.CSeq()
	key := ackKey{callID: m.CallID(), cseq: n, fromTag: m.FromTag(), toTag: m.ToTag()}
	if !is2xx(m) {
		key.branch = m.Branch()
	}
	return key
}

// An ACK has no status code. Look for a failed INVITE on the same
// branch first, then a 2xx in the same dialog.
func matchACK[V any](ack *sip.Message, finals map[ackKey]V) ackKey {
	key := ackKeyFor(ack)
	if _, ok := finals[key]; !ok {
		key.branch = ""
	}
	return key
}

// A final response matches the INVITE transaction and dialog. A PRACK
// matches the dialog, RSeq and INVITE CSeq but has a branch of its own.
type reliableKey struct {
	id   dialog
	tx   sip.TxKey
	rseq int
}

// retransmissions is what the UA repeats and what it answered, keyed by
// transaction. The script, the reader, Hangup and the repeat goroutines
// all use it.
type retransmissions struct {
	mu        sync.Mutex
	requests  map[sip.TxKey]*repeating     // requests being repeated
	finals    map[ackKey]*repeating        // final responses to INVITEs being repeated
	reliables map[reliableKey]*repeating   // reliable provisional responses being repeated
	responses map[responseKey]*sentMessage // the last response to each request received
	acks      map[ackKey]*sentMessage      // received INVITE finals, nil until we send the ACK
}

func newRetransmissions() *retransmissions {
	return &retransmissions{
		requests:  make(map[sip.TxKey]*repeating),
		finals:    make(map[ackKey]*repeating),
		reliables: make(map[reliableKey]*repeating),
		responses: make(map[responseKey]*sentMessage),
		acks:      make(map[ackKey]*sentMessage),
	}
}

// repeating is a message being repeated. slow makes every later interval
// T2.
type repeating struct {
	stop chan struct{}
	slow atomic.Bool
}

// sentMessage is a message the UA may send again. msg is a copy, for the
// log, because the script may edit the message it holds.
type sentMessage struct {
	data []byte
	msg  *sip.Message
	dst  netip.AddrPort
}

// record notes a message the UA sends: it starts repeating a request or
// a final or reliable response, and keeps a response or an ACK to send
// again when a copy of what it answers comes. Send calls it before the
// data leaves, so that an answer always finds the repeat it stops.
func (u *UA) record(data []byte, m *sip.Message, dst netip.AddrPort) {
	rt := u.rt
	rt.mu.Lock()
	defer rt.mu.Unlock()
	s := sentMessage{data: bytes.Clone(data), msg: m.Clone(), dst: dst}
	switch {
	case m.Method() == "ACK":
		key := matchACK(m, rt.acks)
		if _, ok := rt.acks[key]; ok {
			rt.acks[key] = &s
		}
	case m.IsRequest():
		if u.opts.Transport != UDP {
			return
		}
		startRepeat(u, rt.requests, m.TxKey(), s, m.Method() != "INVITE")
	default:
		key := m.TxKey()
		rt.responses[responseKey{key, dst}] = &s
		if key.Method != "INVITE" {
			return
		}
		id := dialogOf(m, true)
		if m.StatusCode() >= 200 {
			for k := range rt.reliables {
				if k.id == id && k.tx == key {
					stopRepeat(rt.reliables, k)
				}
			}
			if u.opts.Transport == UDP || is2xx(m) {
				startRepeat(u, rt.finals, ackKeyFor(m), s, true)
			}
		} else if rseq := m.ReliableRSeq(); rseq != 0 {
			startRepeat(u, rt.reliables, reliableKey{id, key, rseq}, s, false)
		}
	}
}

// startRepeat starts repeating s; a repeat of the same transaction stops.
// capped stops the interval from growing beyond T2.
func startRepeat[K comparable](u *UA, repeats map[K]*repeating, key K, s sentMessage, capped bool) {
	stopRepeat(repeats, key)
	r := &repeating{stop: make(chan struct{})}
	repeats[key] = r
	u.wg.Go(func() { u.repeat(s, capped, r) })
}

func stopRepeat[K comparable](repeats map[K]*repeating, key K) {
	if r, ok := repeats[key]; ok {
		close(r.stop)
		delete(repeats, key)
	}
}

// repeat is a repeat goroutine: it sends s again after T1, 2*T1, 4*T1...
// until r stops, the UA closes, or 64*T1 have passed.
func (u *UA) repeat(s sentMessage, capped bool, r *repeating) {
	interval := u.opts.T1
	giveUp := time.After(64 * u.opts.T1)
	for {
		select {
		case <-r.stop:
			return
		case <-u.done:
			return
		case <-giveUp:
			return
		case <-time.After(interval):
		}
		u.resend(s)
		switch {
		case r.slow.Load():
			interval = u.opts.T2
		case capped:
			interval = min(2*interval, u.opts.T2)
		default:
			interval *= 2
		}
	}
}

// acknowledge stops the reliable response named by a PRACK. Its own
// transaction uses a fresh branch, so RAck identifies the INVITE.
func (rt *retransmissions) acknowledge(prack *sip.Message) {
	rseq, cseq, ok := prack.RAck()
	if !ok {
		return
	}
	id := dialogOf(prack, false)
	for k := range rt.reliables {
		if k.id == id && k.rseq == rseq && k.tx.CSeq == cseq {
			stopRepeat(rt.reliables, k)
		}
	}
}

// receive stops the repeats answered by m and returns the cached answer
// to resend if m is a copy. The caller sends it after the lock is released.
func (rt *retransmissions) receive(m *sip.Message, src netip.AddrPort) *sentMessage {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if m.Method() == "ACK" {
		stopRepeat(rt.finals, matchACK(m, rt.finals))
		return nil
	}
	key := m.TxKey()
	if m.IsRequest() {
		if m.Method() == "PRACK" {
			rt.acknowledge(m)
		}
		return rt.responses[responseKey{key, src}]
	}

	final := m.StatusCode() >= 200
	switch {
	case key.Method == "INVITE" || final:
		stopRepeat(rt.requests, key)
	case rt.requests[key] != nil:
		rt.requests[key].slow.Store(true)
	}
	if key.Method != "INVITE" || !final {
		return nil
	}

	// Remember which ACK to expect, even before the script sends it.
	ack := ackKeyFor(m)
	if answer, seen := rt.acks[ack]; seen {
		return answer
	}
	rt.acks[ack] = nil
	return nil
}

// resend sends a message again, and logs it as a retransmission.
func (u *UA) resend(s sentMessage) {
	at, err := u.write(s.data, s.dst)
	if err != nil {
		return
	}
	u.event(Event{Time: at, Kind: Sent, Peer: s.dst, Msg: s.msg, Retransmitted: true})
}
