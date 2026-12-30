package ua

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sipsolutions/siptwin/internal/sip"
)

const (
	connectTimeout = 5 * time.Second // the TLS handshake included
	writeTimeout   = 5 * time.Second // for a peer that stopped reading
)

// tcp listens on the UA's address and keeps the connections opened from
// either side. A message goes on the connection with its destination, which
// connect opens when there is none, from a port of its own: the listener
// has the UA's.
//
// With a TLS configuration, every connection is encrypted.
type tcp struct {
	ln       *net.TCPListener
	dialer   net.Dialer
	tls      *tls.Config // nil for plain TCP
	incoming chan received
	done     chan struct{}
	wg       sync.WaitGroup

	mu    sync.Mutex
	conns []net.Conn // *net.TCPConn or *tls.Conn
	open  bool       // false once closed
}

// listenTCP opens a listener on bind. It also returns the address the UA
// writes in messages.
func listenTCP(bind, remote netip.AddrPort, config *tls.Config) (*tcp, netip.AddrPort, error) {
	ln, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(bind))
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	t := &tcp{ln: ln, tls: config, incoming: make(chan received), done: make(chan struct{}), open: true}
	if !bind.Addr().IsUnspecified() {
		t.dialer.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(bind.Addr(), 0))
	}
	t.wg.Go(t.accept)
	port := ln.Addr().(*net.TCPAddr).AddrPort().Port()
	return t, netip.AddrPortFrom(localIP(bind.Addr(), remote), port), nil
}

func (t *tcp) accept() {
	for {
		c, err := t.ln.AcceptTCP()
		if err != nil {
			return // the listener was closed
		}
		if t.tls != nil {
			t.add(tls.Server(c, t.tls)) // the first read does the handshake
		} else {
			t.add(c)
		}
	}
}

// add starts reading a connection.
func (t *tcp) add(c net.Conn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.open {
		_ = c.Close()
		return
	}
	t.conns = append(t.conns, c)
	t.wg.Go(func() { t.read(c) })
}

// read passes on the messages of a connection, then why it ended.
func (t *tcp) read(c net.Conn) {
	r := bufio.NewReader(c)
	for {
		data, err := sip.ReadMessage(r)
		if err != nil {
			t.drop(c)
		}
		if errors.Is(err, net.ErrClosed) {
			return // closed by the UA
		}
		select {
		case t.incoming <- received{data: data, src: peerOf(c), dst: localOf(c), closed: err}:
		case <-t.done:
			return
		}
		if err != nil {
			return
		}
	}
}

func (t *tcp) drop(c net.Conn) {
	t.mu.Lock()
	t.conns = slices.DeleteFunc(t.conns, func(other net.Conn) bool { return other == c })
	t.mu.Unlock()
	_ = c.Close()
}

// connTo returns the latest connection with dst, or nil.
func (t *tcp) connTo(dst netip.AddrPort) net.Conn {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, c := range slices.Backward(t.conns) {
		if peerOf(c) == dst {
			return c
		}
	}
	return nil
}

func (t *tcp) connect(ctx context.Context, dst netip.AddrPort) error {
	if t.connTo(dst) != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()
	c, err := t.dialer.DialContext(ctx, "tcp4", dst.String())
	if err != nil {
		return err
	}
	if t.tls != nil {
		if c, err = t.secure(ctx, c, dst); err != nil {
			return err
		}
	}
	t.add(c)
	return nil
}

// secure does the TLS handshake of a connection the UA opened. The
// certificate must be for the configured name, else for the IP of dst.
func (t *tcp) secure(ctx context.Context, conn net.Conn, dst netip.AddrPort) (net.Conn, error) {
	config := t.tls.Clone()
	if config.ServerName == "" {
		config.ServerName = dst.Addr().String()
	}
	c := tls.Client(conn, config)
	if err := c.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("TLS handshake: %w", err)
	}
	return c, nil
}

func (t *tcp) send(data []byte, dst netip.AddrPort) (netip.AddrPort, error) {
	c := t.connTo(dst)
	if c == nil {
		return netip.AddrPort{}, errors.New("the connection is closed")
	}
	err := c.SetWriteDeadline(time.Now().Add(writeTimeout))
	if err == nil {
		_, err = c.Write(data)
	}
	if err != nil {
		if secured, ok := c.(*tls.Conn); ok {
			_ = secured.NetConn().Close() // so that drop does not wait to say goodbye
		}
		t.drop(c) // the peer may have part of the message
		return netip.AddrPort{}, err
	}
	return localOf(c), nil
}

func (t *tcp) receive() (received, bool) {
	select {
	case r := <-t.incoming:
		return r, true
	case <-t.done:
		return received{}, false
	}
}

func (t *tcp) close() {
	close(t.done)
	_ = t.ln.Close()
	t.mu.Lock()
	t.open = false
	for _, c := range t.conns {
		_ = c.Close()
	}
	t.mu.Unlock()
	t.wg.Wait()
}

func peerOf(c net.Conn) netip.AddrPort  { return unmapped(c.RemoteAddr().(*net.TCPAddr).AddrPort()) }
func localOf(c net.Conn) netip.AddrPort { return unmapped(c.LocalAddr().(*net.TCPAddr).AddrPort()) }
