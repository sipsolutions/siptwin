// Package agent is one SIP endpoint played by siptwin: a UDP socket, a
// reader goroutine and an inbox of received messages.
//
// Two goroutines touch an Agent:
//   - the reader goroutine drops keepalives, unparseable datagrams and
//     retransmissions, answers out-of-dialog OPTIONS, and queues the rest;
//   - the script goroutine calls every exported method.
//
// Fields marked "script goroutine only" need no locking for that reason.
package agent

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

// Options configures an Agent.
type Options struct {
	Name        string
	Bind        string          // "ip:port", ":port", "ip", or "" for any free port
	Remote      string          // "ip:port" requests are sent to; may be empty
	AutoOptions bool            // answer out-of-dialog OPTIONS with 200 OK
	OldCallIDs  map[string]bool // Call-IDs of earlier test files; read-only
	NewID       func() string   // makes Call-IDs, tags and branches; random when nil
	Tap         func(at time.Time, src, dst netip.AddrPort, datagram []byte)
	OnEvent     func(Event) // called from both goroutines; may be nil
}

// Agent is one SIP endpoint.
type Agent struct {
	opts       Options
	conn       *net.UDPConn
	local      netip.AddrPort // the address written in messages
	remote     netip.AddrPort // invalid when there is no remote
	optionsTag string         // To tag of automatic OPTIONS answers
	inbox      chan Incoming
	done       chan struct{}
	closeOnce  sync.Once
	wg         sync.WaitGroup

	// Script goroutine only.
	callID     string
	tag        string
	known      map[string]bool           // Call-IDs that belong to this test
	requestSrc map[string]netip.AddrPort // "Call-ID CSeq" of received requests -> their source
}

// Incoming is a message taken from the network.
type Incoming struct {
	Msg *sip.Message
	Src netip.AddrPort
	At  time.Time
}

// New opens the agent's socket and starts its reader goroutine.
func New(opts Options) (*Agent, error) {
	if opts.NewID == nil {
		opts.NewID = randomID
	}
	bind, err := parseBind(opts.Bind)
	if err != nil {
		return nil, fmt.Errorf("agent %s: bind %q: %w", opts.Name, opts.Bind, err)
	}
	var remote netip.AddrPort
	if opts.Remote != "" {
		remote, err = netip.ParseAddrPort(opts.Remote)
		if err != nil || !remote.Addr().Is4() {
			return nil, fmt.Errorf("agent %s: remote %q is not an IPv4 ip:port", opts.Name, opts.Remote)
		}
	}
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(bind))
	if err != nil {
		return nil, fmt.Errorf("agent %s: cannot bind %s: %w", opts.Name, bind, err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	a := &Agent{
		opts:       opts,
		conn:       conn,
		local:      netip.AddrPortFrom(localIP(bind.Addr(), remote), port),
		remote:     remote,
		optionsTag: opts.NewID(),
		inbox:      make(chan Incoming, 256),
		done:       make(chan struct{}),
		known:      make(map[string]bool),
		requestSrc: make(map[string]netip.AddrPort),
	}
	a.NewCall()
	a.wg.Go(a.read)
	return a, nil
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

func (a *Agent) Name() string { return a.opts.Name }

// LocalAddr returns the address written in messages (local_ip, local_port).
func (a *Agent) LocalAddr() netip.AddrPort { return a.local }

// BindIP returns the IP the socket is bound to: 0.0.0.0 when bind names
// no IP.
func (a *Agent) BindIP() netip.Addr {
	return a.conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
}

// Remote returns where requests are sent; it is invalid when unset.
func (a *Agent) Remote() netip.AddrPort { return a.remote }

func (a *Agent) CallID() string { return a.callID }

// Tag returns the agent's From tag as a UAC, or To tag as a UAS.
func (a *Agent) Tag() string { return a.tag }

func (a *Agent) NewBranch() string { return "z9hG4bK" + a.opts.NewID() }

// NewID returns a new value for a Call-ID or a tag.
func (a *Agent) NewID() string { return a.opts.NewID() }

// NewCall starts a new call: a new Call-ID and a new tag.
func (a *Agent) NewCall() {
	a.callID = a.opts.NewID()
	a.tag = a.opts.NewID()
	a.known[a.callID] = true
}

// KnownCallIDs returns the Call-IDs this agent used in the test.
func (a *Agent) KnownCallIDs() []string {
	return slices.Collect(maps.Keys(a.known))
}

// Destination returns where a message goes: a response goes to the source
// of the request it answers; anything else, including a raw datagram that
// is not SIP (m is nil), goes to the remote.
func (a *Agent) Destination(m *sip.Message) (netip.AddrPort, error) {
	if m != nil && !m.IsRequest() {
		if src, ok := a.requestSrc[requestKey(m)]; ok {
			return src, nil
		}
	}
	if !a.remote.IsValid() {
		return netip.AddrPort{}, fmt.Errorf("agent %s has no remote (pass -v sut=host:port)", a.opts.Name)
	}
	return a.remote, nil
}

func requestKey(m *sip.Message) string {
	n, method := m.CSeq()
	return fmt.Sprintf("%s %d %s", m.CallID(), n, method)
}

// Send writes datagram to dst. m is the parsed datagram, used for logs and
// to learn the Call-IDs of the test; it is nil when the datagram is not
// valid SIP (a raw send).
func (a *Agent) Send(datagram []byte, m *sip.Message, dst netip.AddrPort) error {
	if _, err := a.conn.WriteToUDPAddrPort(datagram, dst); err != nil {
		return fmt.Errorf("agent %s: send to %s: %w", a.opts.Name, dst, err)
	}
	at := time.Now()
	a.tap(at, a.local, dst, datagram)
	text := ""
	if m != nil {
		a.known[m.CallID()] = true
	} else {
		text, _, _ = strings.Cut(string(datagram), "\n")
	}
	a.event(Event{Time: at, Kind: Sent, Peer: dst, Msg: m, Text: strings.TrimSpace(text)})
	return nil
}

// Close stops the reader goroutine and closes the socket. It may be called
// more than once.
func (a *Agent) Close() {
	a.closeOnce.Do(func() {
		close(a.done)
		_ = a.conn.Close() // unblocks the reader
	})
	a.wg.Wait()
}

// read is the reader goroutine.
func (a *Agent) read() {
	dups := sip.NewDupFilter()
	buf := make([]byte, 65536) // a large INVITE must never be truncated
	for {
		n, src, err := a.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return // the socket was closed
		}
		at := time.Now()
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		datagram := bytes.Clone(buf[:n])
		a.tap(at, src, a.local, datagram)

		if len(bytes.TrimSpace(datagram)) == 0 {
			continue // CRLF keepalive
		}
		m, err := sip.Parse(datagram)
		if err != nil {
			a.event(Event{Time: at, Kind: Dropped, Peer: src, Text: err.Error()})
			continue
		}
		if dups.Seen(src.String(), datagram) {
			a.event(Event{Time: at, Kind: Retransmission, Peer: src, Msg: m})
			continue
		}
		if a.opts.AutoOptions && m.Method() == "OPTIONS" && m.ToTag() == "" {
			a.answerOptions(m, src)
			continue
		}
		select {
		case a.inbox <- Incoming{Msg: m, Src: src, At: at}:
		case <-a.done:
			return
		}
	}
}

// answerOptions answers a keepalive OPTIONS so the SUT keeps the agent up.
func (a *Agent) answerOptions(req *sip.Message, src netip.AddrPort) {
	resp := sip.NewResponse(req, 200, "", a.optionsTag)
	resp.Set("Content-Length", "0")
	datagram := resp.Bytes()
	if _, err := a.conn.WriteToUDPAddrPort(datagram, src); err != nil {
		return
	}
	at := time.Now()
	a.tap(at, a.local, src, datagram)
	a.event(Event{Time: at, Kind: AutoAnswered, Peer: src, Msg: req})
}

func (a *Agent) tap(at time.Time, src, dst netip.AddrPort, datagram []byte) {
	if a.opts.Tap != nil {
		a.opts.Tap(at, src, dst, datagram)
	}
}

func (a *Agent) event(e Event) {
	if a.opts.OnEvent != nil {
		e.Agent = a.opts.Name
		a.opts.OnEvent(e)
	}
}
