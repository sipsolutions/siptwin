// Package ua is one SIP user-agent (UA) played by siptwin: a UDP socket, a
// reader goroutine and an inbox of received messages.
//
// Goroutines that touch a UA:
//   - the reader goroutine drops keepalives and unparseable datagrams,
//     answers some requests by itself (answer.go), handles retransmissions
//     (retransmit.go), and queues the rest;
//   - the script goroutine calls every exported method. Hangup, which
//     runs once the script has ended, may run on a goroutine of its own;
//   - one repeat goroutine per message being retransmitted.
//
// Fields marked "script goroutine only" need no locking for that reason.
package ua

import (
	"bytes"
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

// Default retransmission timers (RFC 3261 section 17).
const (
	DefaultT1 = 500 * time.Millisecond
	DefaultT2 = 4 * time.Second
)

// Options configures a UA.
type Options struct {
	Name           string
	Bind           string          // "ip:port", ":port", "ip", or "" for any free port
	Remote         string          // "ip:port" or "ip" (port 5060) requests are sent to; may be empty
	AutoOptions    bool            // answer out-of-dialog OPTIONS with 200 OK
	AutoAnswer     bool            // answer INFO, NOTIFY, OPTIONS and UPDATE in active dialogs with 200 OK (answer.go)
	AutoRetransmit bool            // retransmit (retransmit.go); when off, copies of messages reach Expect
	T1, T2         time.Duration   // retransmission timers; 500 ms and 4 s when zero
	OldCallIDs     map[string]bool // Call-IDs of earlier test files; read-only
	Tap            func(at time.Time, src, dst netip.AddrPort, datagram []byte)
	OnBind         func(netip.AddrPort) netip.AddrPort // a valid result overrides Remote
	OnEvent        func(Event)                         // called from both goroutines; may be nil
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
	dialogs    *dialogs // Contacts for automatic replies and cleanup (answer.go)

	// Script goroutine only.
	callID     string
	tag        string
	known      map[string]bool              // Call-IDs that belong to this test
	requestSrc map[sip.TxKey]netip.AddrPort // source of each received request
	calls      []*call                      // INVITE calls, for Hangup (hangup.go)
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
	if opts.T1 == 0 {
		opts.T1 = DefaultT1
	}
	if opts.T2 == 0 {
		opts.T2 = DefaultT2
	}
	bind, err := ParseBind(opts.Bind)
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
		optionsTag: sip.NewID(),
		inbox:      make(chan Incoming, 256),
		done:       make(chan struct{}),
		rt:         newRetransmissions(),
		dialogs:    newDialogs(),
		known:      make(map[string]bool),
		requestSrc: make(map[sip.TxKey]netip.AddrPort),
	}
	if opts.OnBind != nil {
		if peer := opts.OnBind(u.local); peer.IsValid() {
			u.remote = peer
		}
	}
	u.NewCall()
	u.wg.Go(u.read)
	return u, nil
}

// ParseBind accepts "ip:port", ":port", "ip" and "".
func ParseBind(s string) (netip.AddrPort, error) {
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

// NewCall starts a new call: a new Call-ID and a new tag.
func (u *UA) NewCall() {
	u.callID = sip.NewID()
	u.tag = sip.NewID()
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
		if src, ok := u.requestSrc[m.TxKey()]; ok {
			return src, nil
		}
	}
	if !u.remote.IsValid() {
		return netip.AddrPort{}, fmt.Errorf("UA %s has no remote", u.opts.Name)
	}
	return u.remote, nil
}

// Send writes datagram to dst, and returns when it was sent. m is the
// parsed datagram, used for logs and to follow the test's calls and
// dialogs; it is nil when the datagram is not valid SIP (a raw send). The
// reader learns what m changes before the datagram leaves, so that the
// SUT's answer cannot come first. With lose, the datagram is lost: the
// UA writes nothing but acts as if it had sent it, so its repeat, or its
// cached answer to the SUT's next copy, delivers the message.
func (u *UA) Send(datagram []byte, m *sip.Message, dst netip.AddrPort, lose bool) (time.Time, error) {
	at, err := u.transmit(datagram, m, dst, lose)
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
	u.event(Event{Time: at, Kind: Sent, Peer: dst, Msg: m, Text: strings.TrimSpace(text), Lost: lose})
	return at, nil
}

// transmit registers both scripted sends and automatic replies before a
// fast peer can answer. Retransmissions reuse the original registration.
func (u *UA) transmit(datagram []byte, m *sip.Message, dst netip.AddrPort, lost bool) (time.Time, error) {
	if m != nil {
		u.dialogs.track(m, true)
		if u.opts.AutoRetransmit {
			u.record(datagram, m, dst)
		}
	}
	if lost {
		return time.Now(), nil
	}
	return u.writeDatagram(datagram, dst)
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
		if !copied {
			u.dialogs.track(m, false)
		}
		if resp := u.autoAnswer(m); resp != nil {
			u.answer(m, resp, src)
			continue
		}
		select {
		case u.inbox <- Incoming{Msg: m, Src: src, At: at, Retransmitted: copied}:
		case <-u.done:
			return
		}
	}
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
