// Package ua is one SIP user-agent (UA) played by siptwin: a UDP socket, a
// reader goroutine and an inbox of received messages.
//
// Goroutines that touch a UA:
//   - the reader goroutine drops keepalives and unparseable datagrams,
//     answers out-of-dialog OPTIONS, handles retransmissions
//     (retransmit.go), and queues the rest;
//   - the script goroutine calls every exported method. Hangup, which
//     runs once the script has ended, may run on a goroutine of its own;
//   - one repeat goroutine per message being retransmitted.
//
// Fields marked "script goroutine only" need no locking for that reason.
package ua

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"siptwin/internal/sip"
)

// Options configures a UA.
type Options struct {
	Name           string
	Bind           string          // "ip:port", ":port", "ip", or "" for any free port
	Remote         string          // "ip:port" or "ip" (port 5060) requests are sent to; may be empty
	AutoOptions    bool            // answer out-of-dialog OPTIONS with 200 OK
	AutoRetransmit bool            // retransmit (retransmit.go); when off, copies of messages reach Expect
	T1, T2         time.Duration   // retransmission timers; 500 ms and 4 s when zero
	OldCallIDs     map[string]bool // Call-IDs of earlier test files; read-only
	NewID          func() string   // makes Call-IDs, tags and branches; random when nil
	Tap            func(at time.Time, src, dst netip.AddrPort, datagram []byte)
	OnEvent        func(Event) // called from both goroutines; may be nil
}

// UA is one SIP endpoint.
type UA struct {
	opts       Options
	conn       *net.UDPConn
	local      netip.AddrPort // the address written in messages
	remote     netip.AddrPort // invalid when there is no remote
	optionsTag string         // To tag of automatic OPTIONS answers
	inbox      chan Incoming
	done       chan struct{}
	closeOnce  sync.Once
	wg         sync.WaitGroup
	rt         *retransmissions

	// Script goroutine only.
	callID     string
	tag        string
	known      map[string]bool                   // Call-IDs that belong to this test
	requestSrc map[transactionKey]netip.AddrPort // source of each received request
	calls      []*call                           // INVITE calls, for Hangup (hangup.go)
}

// Incoming is a message taken from the network.
type Incoming struct {
	Msg           *sip.Message
	Src           netip.AddrPort
	At            time.Time
	Retransmitted bool // a copy of a message already received (AutoRetransmit off)
}

// New opens the UA's socket and starts its reader goroutine.
func New(opts Options) (*UA, error) {
	if opts.NewID == nil {
		opts.NewID = randomID
	}
	if opts.T1 == 0 {
		opts.T1 = 500 * time.Millisecond
	}
	if opts.T2 == 0 {
		opts.T2 = 4 * time.Second
	}
	bind, err := parseBind(opts.Bind)
	if err != nil {
		return nil, fmt.Errorf("UA %s: bind %q: %w", opts.Name, opts.Bind, err)
	}
	var remote netip.AddrPort
	if opts.Remote != "" {
		remote, err = ParseAddrPort(opts.Remote)
		if err != nil || !remote.Addr().Is4() {
			return nil, fmt.Errorf("UA %s: remote %q is not an IPv4 ip:port", opts.Name, opts.Remote)
		}
	}
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(bind))
	if err != nil {
		return nil, fmt.Errorf("UA %s: cannot bind %s: %w", opts.Name, bind, err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	u := &UA{
		opts:       opts,
		conn:       conn,
		local:      netip.AddrPortFrom(localIP(bind.Addr(), remote), port),
		remote:     remote,
		optionsTag: opts.NewID(),
		inbox:      make(chan Incoming, 256),
		done:       make(chan struct{}),
		rt:         newRetransmissions(),
		known:      make(map[string]bool),
		requestSrc: make(map[transactionKey]netip.AddrPort),
	}
	u.NewCall()
	u.wg.Go(u.read)
	return u, nil
}

// parseBind accepts "ip:port", ":port", "ip" and "".
func parseBind(s string) (netip.AddrPort, error) {
	switch {
	case s == "":
		return netip.AddrPortFrom(netip.IPv4Unspecified(), 0), nil
	case strings.HasPrefix(s, ":"):
		s = "0.0.0.0" + s
	case !strings.Contains(s, ":"):
		s += ":0"
	}
	ap, err := netip.ParseAddrPort(s)
	if err == nil && !ap.Addr().Is4() {
		err = fmt.Errorf("only IPv4 is supported")
	}
	return ap, err
}

// ParseAddrPort is netip.ParseAddrPort with port 5060 when s has none.
func ParseAddrPort(s string) (netip.AddrPort, error) {
	if !strings.Contains(s, ":") {
		s += ":5060"
	}
	return netip.ParseAddrPort(s)
}

// localIP picks the IP written in messages: the bind IP when one is given,
// else the source IP the system would use to reach remote, else loopback.
func localIP(bind netip.Addr, remote netip.AddrPort) netip.Addr {
	if !bind.IsUnspecified() {
		return bind
	}
	if remote.IsValid() {
		// Connecting a UDP socket sends nothing; it only picks a route.
		if c, err := net.Dial("udp4", remote.String()); err == nil {
			defer c.Close()
			return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
		}
	}
	return netip.AddrFrom4([4]byte{127, 0, 0, 1})
}

func randomID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (u *UA) Name() string { return u.opts.Name }

// LocalAddr returns the address written in messages (local_ip, local_port).
func (u *UA) LocalAddr() netip.AddrPort { return u.local }

// BindIP returns the IP the socket is bound to: 0.0.0.0 when bind names
// no IP.
func (u *UA) BindIP() netip.Addr {
	return u.conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
}

// Remote returns where requests are sent; it is invalid when unset.
func (u *UA) Remote() netip.AddrPort { return u.remote }

func (u *UA) CallID() string { return u.callID }

// Tag returns the UA's From tag as a UAC, or To tag as a UAS.
func (u *UA) Tag() string { return u.tag }

func (u *UA) NewBranch() string { return "z9hG4bK" + u.opts.NewID() }

// NewID returns a new value for a Call-ID or a tag.
func (u *UA) NewID() string { return u.opts.NewID() }

// NewCall starts a new call: a new Call-ID and a new tag.
func (u *UA) NewCall() {
	u.callID = u.opts.NewID()
	u.tag = u.opts.NewID()
	u.known[u.callID] = true
}

// KnownCallIDs returns the Call-IDs this UA used in the test.
func (u *UA) KnownCallIDs() []string {
	return slices.Collect(maps.Keys(u.known))
}

// Destination returns where a message goes: a response goes to the source
// of the request it answers; anything else, including a raw datagram that
// is not SIP (m is nil), goes to the remote.
func (u *UA) Destination(m *sip.Message) (netip.AddrPort, error) {
	if m != nil && !m.IsRequest() {
		if src, ok := u.requestSrc[requestKey(m)]; ok {
			return src, nil
		}
	}
	if !u.remote.IsValid() {
		return netip.AddrPort{}, fmt.Errorf("UA %s has no remote (pass -v sut=host:port)", u.opts.Name)
	}
	return u.remote, nil
}

type transactionKey struct {
	callID string
	cseq   int
	method string
	branch string
}

// requestKey identifies a request and its responses. Forks can share
// Call-ID and CSeq, but each has its own top Via branch.
func requestKey(m *sip.Message) transactionKey {
	n, method := m.CSeq()
	return transactionKey{callID: m.CallID(), cseq: n, method: method, branch: m.Branch()}
}

// Send writes datagram to dst, and returns when it was sent. m is the
// parsed datagram, used for logs and to learn the Call-IDs of the test; it
// is nil when the datagram is not valid SIP (a raw send).
func (u *UA) Send(datagram []byte, m *sip.Message, dst netip.AddrPort) (time.Time, error) {
	if m != nil && u.opts.AutoRetransmit {
		u.record(datagram, m, dst)
	}
	at, err := u.writeDatagram(datagram, dst)
	if err != nil {
		return time.Time{}, fmt.Errorf("UA %s: send to %s: %w", u.opts.Name, dst, err)
	}
	text := ""
	if m != nil {
		u.known[m.CallID()] = true
		u.track(m, true, dst)
	} else {
		text, _, _ = strings.Cut(string(datagram), "\n")
	}
	u.event(Event{Time: at, Kind: Sent, Peer: dst, Msg: m, Text: strings.TrimSpace(text)})
	return at, nil
}

// Close stops the reader and repeat goroutines and closes the socket. It
// may be called more than once.
func (u *UA) Close() {
	u.closeOnce.Do(func() {
		close(u.done)
		_ = u.conn.Close() // unblocks the reader
	})
	u.wg.Wait()
}

func (u *UA) read() {
	dups := sip.NewDupFilter()
	buf := make([]byte, 65536) // a large INVITE must never be truncated
	for {
		n, src, err := u.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return // the socket was closed
		}
		at := time.Now()
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		datagram := bytes.Clone(buf[:n])
		if u.opts.Tap != nil {
			captureMu.Lock()
			u.opts.Tap(at, src, u.local, datagram)
			captureMu.Unlock()
		}

		if len(bytes.TrimSpace(datagram)) == 0 {
			continue // CRLF keepalive
		}
		m, err := sip.Parse(datagram)
		if err != nil {
			u.event(Event{Time: at, Kind: Dropped, Peer: src, Text: err.Error()})
			continue
		}
		copied := dups.Seen(src.String(), datagram)
		if u.opts.AutoOptions && m.Method() == "OPTIONS" && m.ToTag() == "" {
			u.answerOptions(m, src)
			continue
		}
		if u.opts.AutoRetransmit {
			answer := u.rt.receive(m, src)
			if copied {
				u.event(Event{Time: at, Kind: Retransmission, Peer: src, Msg: m})
				if answer != nil {
					u.resend(*answer)
				}
				continue
			}
		}
		select {
		case u.inbox <- Incoming{Msg: m, Src: src, At: at, Retransmitted: copied}:
		case <-u.done:
			return
		}
	}
}

// answerOptions answers a keepalive OPTIONS so the SUT keeps the UA up.
func (u *UA) answerOptions(req *sip.Message, src netip.AddrPort) {
	resp := sip.NewResponse(req, 200, "", u.optionsTag)
	resp.UpdateContentLength()
	at, err := u.writeDatagram(resp.Bytes(), src)
	if err != nil {
		return
	}
	u.event(Event{Time: at, Kind: AutoAnswered, Peer: src, Msg: req})
}

// captureMu orders UDP writes and their capture across all UAs: every UA
// of a run taps the same pcap, and a datagram one UA sends can reach
// another (through the SUT) before the sender has recorded it.
var captureMu sync.Mutex

// Hold the capture lock across the write so a fast answer cannot be
// recorded first. Timestamp before the write and record only on success.
func (u *UA) writeDatagram(datagram []byte, dst netip.AddrPort) (time.Time, error) {
	if u.opts.Tap != nil {
		captureMu.Lock()
		defer captureMu.Unlock()
	}
	at := time.Now()
	if _, err := u.conn.WriteToUDPAddrPort(datagram, dst); err != nil {
		return time.Time{}, err
	}
	if u.opts.Tap != nil {
		u.opts.Tap(at, u.local, dst, datagram)
	}
	return at, nil
}

func (u *UA) event(e Event) {
	if u.opts.OnEvent != nil {
		e.UA = u.opts.Name
		u.opts.OnEvent(e)
	}
}
