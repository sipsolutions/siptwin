// Package ua is one SIP user-agent (UA) played by siptwin: a transport
// (transport.go), a reader goroutine and an inbox of received messages.
//
// Goroutines that touch a UA:
//   - the reader goroutine drops keepalives and what is not valid SIP,
//     answers some requests by itself (answer.go), handles retransmissions
//     (retransmit.go), and queues the rest;
//   - the script goroutine calls every exported method. Hangup, which
//     runs once the script has ended, may run on a goroutine of its own;
//   - one repeat goroutine per message being retransmitted;
//   - over TCP and TLS, one goroutine per connection, which only feeds the reader
//     goroutine (tcp.go).
//
// Fields marked "script goroutine only" need no locking for that reason.
package ua

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sipsolutions/siptwin/internal/sip"
)

// Default retransmission timers (RFC 3261 section 17).
const (
	DefaultT1 = 500 * time.Millisecond
	DefaultT2 = 4 * time.Second
)

// Options configures a UA.
type Options struct {
	Name           string
	Transport      string          // UDP, TCP or TLS; UDP when empty
	TLS            *tls.Config     // for TLS, both ways; without a certificate the UA makes its own
	Bind           string          // "ip:port", ":port", "ip", or "" for any free port
	Remote         string          // "ip:port" or "ip" (see ParseAddrPort) requests are sent to; may be empty
	AutoOptions    bool            // answer out-of-dialog OPTIONS with 200 OK
	AutoRetransmit bool            // retransmit (retransmit.go); when off, copies of messages reach Expect
	T1, T2         time.Duration   // retransmission timers; 500 ms and 4 s when zero
	OldCallIDs     map[string]bool // Call-IDs of earlier test files; read-only
	Tap            func(at time.Time, src, dst netip.AddrPort, data []byte)
	OnBind         func(netip.AddrPort) netip.AddrPort // a valid result overrides Remote
	OnEvent        func(Event)                         // called from both goroutines; may be nil
}

// UA is one SIP endpoint.
type UA struct {
	opts       Options
	transport  transport
	bindIP     netip.Addr     // 0.0.0.0 when bind names no IP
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
	known      map[string]bool              // Call-IDs that belong to this test
	requestSrc map[sip.TxKey]netip.AddrPort // source of each received request
	calls      []*call                      // INVITE calls, for DialogRequest and Hangup (hangup.go)
}

// Incoming is a message taken from the network.
type Incoming struct {
	Msg           *sip.Message
	Src           netip.AddrPort
	At            time.Time
	Retransmitted bool // a copy of a message already received (AutoRetransmit off)
}

// New opens the UA's transport and starts its reader goroutine.
func New(opts Options) (*UA, error) {
	opts.Transport = cmp.Or(opts.Transport, UDP)
	opts.T1 = cmp.Or(opts.T1, DefaultT1)
	opts.T2 = cmp.Or(opts.T2, DefaultT2)
	bind, err := ParseBind(opts.Bind)
	if err != nil {
		return nil, fmt.Errorf("UA %s: bind %q: %w", opts.Name, opts.Bind, err)
	}
	var remote netip.AddrPort
	if opts.Remote != "" {
		remote, err = ParseAddrPort(opts.Remote, opts.Transport)
		if err != nil || !remote.Addr().Is4() {
			return nil, fmt.Errorf("UA %s: remote %q is not an IPv4 ip:port", opts.Name, opts.Remote)
		}
	}
	transport, local, err := listen(opts, bind, remote)
	if err != nil {
		return nil, fmt.Errorf("UA %s: cannot bind %s: %w", opts.Name, bind, err)
	}
	u := &UA{
		opts:       opts,
		transport:  transport,
		bindIP:     bind.Addr(),
		local:      local,
		remote:     remote,
		optionsTag: sip.NewID(),
		inbox:      make(chan Incoming, 256),
		done:       make(chan struct{}),
		rt:         newRetransmissions(),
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

// ParseAddrPort is netip.ParseAddrPort with the transport's port when s has
// none: 5061 for TLS, else 5060 (RFC 3261 section 18.1.1).
func ParseAddrPort(s, transport string) (netip.AddrPort, error) {
	if !strings.Contains(s, ":") {
		if transport == TLS {
			s += ":5061"
		} else {
			s += ":5060"
		}
	}
	return netip.ParseAddrPort(s)
}

func (u *UA) Name() string { return u.opts.Name }

// Transport returns UDP, TCP or TLS.
func (u *UA) Transport() string { return u.opts.Transport }

// LocalAddr returns the address written in messages (local_ip, local_port).
func (u *UA) LocalAddr() netip.AddrPort { return u.local }

// BindIP returns the IP the UA is bound to: 0.0.0.0 when bind names no IP.
func (u *UA) BindIP() netip.Addr { return u.bindIP }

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
// of the request it answers; anything else, including raw data that is not
// SIP (m is nil), goes to the remote.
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

// Send writes data to dst, and returns when it was sent. m is the parsed
// data, used for logs and to follow the test's calls and dialogs; it is nil
// when the data is not valid SIP (a raw send). The reader learns what m
// changes before the data leaves, so that the SUT's answer cannot come
// first.
//
// Over TCP and TLS, Send opens a connection to dst when there is none, unless ctx
// ends first.
func (u *UA) Send(ctx context.Context, data []byte, m *sip.Message, dst netip.AddrPort) (time.Time, error) {
	var at time.Time
	err := u.transport.connect(ctx, dst)
	if err == nil {
		at, err = u.transmit(data, m, dst)
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("UA %s: send to %s: %w", u.opts.Name, dst, err)
	}
	text := ""
	if m != nil {
		u.known[m.CallID()] = true
		u.track(m, true, dst)
	} else {
		text, _, _ = strings.Cut(string(data), "\n")
		text = cmp.Or(strings.TrimSpace(text), fmt.Sprintf("%.40q", data)) // a keepalive is only line ends
	}
	u.event(Event{Time: at, Kind: Sent, Peer: dst, Msg: m, Text: text})
	return at, nil
}

// transmit registers the repeats of both scripted sends and automatic
// replies before a fast peer can answer. Retransmissions reuse the
// original registration.
func (u *UA) transmit(data []byte, m *sip.Message, dst netip.AddrPort) (time.Time, error) {
	if m != nil && u.opts.AutoRetransmit {
		u.record(data, m, dst)
	}
	return u.write(data, dst)
}

// Close stops the reader and repeat goroutines and closes the transport. It
// may be called more than once.
func (u *UA) Close() {
	u.closeOnce.Do(func() {
		close(u.done)
		u.transport.close() // unblocks the reader
	})
	u.wg.Wait()
}

func (u *UA) read() {
	dups := sip.NewDupFilter()
	for {
		r, ok := u.transport.receive()
		if !ok {
			return // the transport was closed
		}
		at, src := time.Now(), r.src
		if u.opts.Tap != nil {
			captureMu.Lock()
			u.opts.Tap(at, src, r.dst, r.data)
			captureMu.Unlock()
		}

		if r.closed != nil {
			u.event(Event{Time: at, Kind: Closed, Peer: src, Text: r.reason()})
			continue
		}
		if len(bytes.TrimSpace(r.data)) == 0 {
			continue // CRLF keepalive
		}
		m, err := sip.Parse(r.data)
		if err != nil {
			u.event(Event{Time: at, Kind: Dropped, Peer: src, Text: err.Error()})
			continue
		}
		copied := dups.Seen(src.String(), r.data)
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
		if resp := u.autoAnswer(m); resp != nil {
			u.answer(m, resp, src)
			continue
		}
		select {
		case u.inbox <- Incoming{Msg: m, Src: src, At: at, Retransmitted: copied}:
		case <-u.done: // read on until the transport is closed
		}
	}
}

// captureMu orders writes and their capture across all UAs: every UA
// of a run taps the same pcap, and a message one UA sends can reach
// another (through the SUT) before the sender has recorded it.
var captureMu sync.Mutex

// Hold the capture lock across the write so a fast answer cannot be
// recorded first. Timestamp before the write and record only on success.
func (u *UA) write(data []byte, dst netip.AddrPort) (time.Time, error) {
	if u.opts.Tap != nil {
		captureMu.Lock()
		defer captureMu.Unlock()
	}
	at := time.Now()
	src, err := u.transport.send(data, dst)
	if err != nil {
		return time.Time{}, err
	}
	if u.opts.Tap != nil {
		u.opts.Tap(at, src, dst, data)
	}
	return at, nil
}

func (u *UA) event(e Event) {
	if u.opts.OnEvent != nil {
		e.UA = u.opts.Name
		u.opts.OnEvent(e)
	}
}
