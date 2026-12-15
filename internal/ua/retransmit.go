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
// A copy is a datagram byte-identical to one received from the same
// source, and a transaction is named by requestKey: Call-ID, CSeq number
// and method.

// retransmissions is what the UA repeats and what it answered, keyed by
// transaction. The script, the reader, Hangup and the repeat goroutines
// all use it.
type retransmissions struct {
	mu        sync.Mutex
	requests  map[transactionKey]chan struct{} // requests being repeated; closing the channel stops one
	finals    map[transactionKey]chan struct{} // final responses to INVITEs being repeated
	responses map[transactionKey]sentMessage   // the last response to each request received
	acks      map[transactionKey]sentMessage   // the ACK of each final response to an INVITE, by the INVITE's key
}

func newRetransmissions() *retransmissions {
	return &retransmissions{
		requests:  make(map[transactionKey]chan struct{}),
		finals:    make(map[transactionKey]chan struct{}),
		responses: make(map[transactionKey]sentMessage),
		acks:      make(map[transactionKey]sentMessage),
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
		rt.acks[inviteKey(m)] = s
	case m.IsRequest():
		u.startRepeat(rt.requests, requestKey(m), s, m.Method() != "INVITE")
	default:
		key := requestKey(m)
		rt.responses[key] = s
		if key.method == "INVITE" && m.StatusCode() >= 200 {
			u.startRepeat(rt.finals, key, s, true)
		}
	}
}

// startRepeat starts repeating s; a repeat of the same transaction stops.
// capped stops the interval from growing beyond T2.
func (u *UA) startRepeat(repeats map[transactionKey]chan struct{}, key transactionKey, s sentMessage, capped bool) {
	stopRepeat(repeats, key)
	stop := make(chan struct{})
	repeats[key] = stop
	u.wg.Go(func() { u.repeat(s, capped, stop) })
}

func stopRepeat(repeats map[transactionKey]chan struct{}, key transactionKey) {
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

// stopRepeats stops the repeats a received message answers: a response
// stops its request (a provisional response only an INVITE), and an ACK
// stops the final response to its INVITE.
func (u *UA) stopRepeats(m *sip.Message) {
	rt := u.rt
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if m.Method() == "ACK" {
		stopRepeat(rt.finals, inviteKey(m))
	} else if !m.IsRequest() {
		key := requestKey(m)
		if key.method == "INVITE" || m.StatusCode() >= 200 {
			stopRepeat(rt.requests, key)
		}
	}
}

// answerCopy sends again what the UA answered a message with, when a copy
// of it comes: its last response to a request, or its ACK of a final
// response to an INVITE.
func (u *UA) answerCopy(m *sip.Message) {
	rt := u.rt
	rt.mu.Lock()
	var answer sentMessage
	var ok bool
	if m.IsRequest() {
		answer, ok = rt.responses[requestKey(m)]
	} else if m.StatusCode() >= 200 {
		answer, ok = rt.acks[requestKey(m)]
	}
	rt.mu.Unlock()
	if ok {
		u.resend(answer)
	}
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

// inviteKey is the transaction key of the INVITE an ACK acknowledges.
func inviteKey(ack *sip.Message) transactionKey {
	key := requestKey(ack)
	key.method = "INVITE"
	return key
}
