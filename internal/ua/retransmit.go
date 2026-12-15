package ua

import (
	"bytes"
	"net/netip"
	"sync"
	"time"

	"siptwin/internal/sip"
)

// Retransmissions over UDP (RFC 3261 section 17), when
// Options.AutoRetransmit is set:
//   - a request the UA sends, other than ACK, is sent again after T1, 2*T1,
//     4*T1... until its response comes: any response for an INVITE, a final
//     one for other requests, whose interval stops growing at T2;
//   - a final response the UA sends to an INVITE is sent again, T1 doubling
//     up to T2, until its ACK comes;
//   - a copy of a request the UA answered gets its last response again, and
//     a copy of a final response the UA acknowledged gets its ACK again.
//
// Every repeat gives up after 64*T1, as timers B, F and H do.
//
// A copy is a datagram byte-identical to one received from the same source.

// Keep replies to identical requests from different UDP peers separate.
type responseKey struct {
	transaction transactionKey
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

// retransmissions is what the UA repeats and what it answered, keyed by
// transaction. The script, the reader, Hangup and the repeat goroutines
// all use it.
type retransmissions struct {
	mu        sync.Mutex
	requests  map[transactionKey]chan struct{} // requests being repeated
	finals    map[ackKey]chan struct{}         // final responses to INVITEs being repeated
	responses map[responseKey]*sentMessage     // the last response to each request received
	acks      map[ackKey]*sentMessage          // received INVITE finals, nil until we send the ACK
}

func newRetransmissions() *retransmissions {
	return &retransmissions{
		requests:  make(map[transactionKey]chan struct{}),
		finals:    make(map[ackKey]chan struct{}),
		responses: make(map[responseKey]*sentMessage),
		acks:      make(map[ackKey]*sentMessage),
	}
}

// sentMessage is a message the UA may send again. msg is a copy, for the
// log, because the script may edit the message it holds.
type sentMessage struct {
	datagram []byte
	msg      *sip.Message
	dst      netip.AddrPort
}

// record notes a message the UA sends: it starts repeating a request or
// a final response to an INVITE, and keeps a response or an ACK to send
// again when a copy of what it answers comes. Send calls it before the
// datagram leaves, so that an answer always finds the repeat it stops.
func (u *UA) record(datagram []byte, m *sip.Message, dst netip.AddrPort) {
	rt := u.rt
	rt.mu.Lock()
	defer rt.mu.Unlock()
	s := sentMessage{datagram: bytes.Clone(datagram), msg: m.Clone(), dst: dst}
	switch {
	case m.Method() == "ACK":
		key := matchACK(m, rt.acks)
		if _, ok := rt.acks[key]; ok {
			rt.acks[key] = &s
		}
	case m.IsRequest():
		startRepeat(u, rt.requests, requestKey(m), s, m.Method() != "INVITE")
	default:
		key := requestKey(m)
		rt.responses[responseKey{key, dst}] = &s
		if key.method == "INVITE" && m.StatusCode() >= 200 {
			startRepeat(u, rt.finals, ackKeyFor(m), s, true)
		}
	}
}

// startRepeat starts repeating s; a repeat of the same transaction stops.
// capped stops the interval from growing beyond T2.
func startRepeat[K comparable](u *UA, repeats map[K]chan struct{}, key K, s sentMessage, capped bool) {
	stopRepeat(repeats, key)
	stop := make(chan struct{})
	repeats[key] = stop
	u.wg.Go(func() { u.repeat(s, capped, stop) })
}

func stopRepeat[K comparable](repeats map[K]chan struct{}, key K) {
	if stop, ok := repeats[key]; ok {
		close(stop)
		delete(repeats, key)
	}
}

// repeat is a repeat goroutine: it sends s again after T1, 2*T1, 4*T1...
// until stop is closed, the UA closes, or 64*T1 have passed.
func (u *UA) repeat(s sentMessage, capped bool, stop <-chan struct{}) {
	interval := u.opts.T1
	giveUp := time.After(64 * u.opts.T1)
	for {
		select {
		case <-stop:
			return
		case <-u.done:
			return
		case <-giveUp:
			return
		case <-time.After(interval):
		}
		u.resend(s)
		interval *= 2
		if capped {
			interval = min(interval, u.opts.T2)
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
	key := requestKey(m)
	if m.IsRequest() {
		return rt.responses[responseKey{key, src}]
	}

	final := m.StatusCode() >= 200
	if key.method == "INVITE" || final {
		stopRepeat(rt.requests, key)
	}
	if key.method != "INVITE" || !final {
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
	if _, err := u.conn.WriteToUDPAddrPort(s.datagram, s.dst); err != nil {
		return
	}
	at := time.Now()
	u.tap(at, u.local, s.dst, s.datagram)
	u.event(Event{Time: at, Kind: Sent, Peer: s.dst, Msg: s.msg, Retransmitted: true})
}
