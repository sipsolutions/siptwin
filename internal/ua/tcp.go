package ua

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sipsolutions/siptwin/internal/sip"
)

const (
	connectTimeout = 5 * time.Second // the TLS handshake included
	writeTimeout   = time.Second     // for a peer that stopped reading
)

// tcp listens on the UA's address and keeps the connections opened from
// either side. A message goes on the connection with its destination, which
// connect opens when there is none, from a port of its own: the listener
// has the UA's.
//
// For TLS, the listener and the dialer add the encryption.
type tcp struct {
	ln       net.Listener
	dial     func(ctx context.Context, network, address string) (net.Conn, error)
	incoming chan received
	wg       sync.WaitGroup

	mu    sync.Mutex
	conns []net.Conn // *net.TCPConn or *tls.Conn
	open  bool       // false once closed
}

// listenTCP opens a listener on bind. It also returns the address the UA
// writes in messages.
func listenTCP(bind, remote netip.AddrPort, config *tls.Config) (*tcp, netip.AddrPort, error) {
	ln, err := net.Listen("tcp4", bind.String())
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	dialer := &net.Dialer{Timeout: connectTimeout, LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(bind.Addr(), 0))}
	t := &tcp{ln: ln, dial: dialer.DialContext, incoming: make(chan received), open: true}
	if config != nil {
		t.ln = tls.NewListener(ln, config) // the first read does the handshake
		t.dial = (&tls.Dialer{NetDialer: dialer, Config: config}).DialContext
	}
	t.wg.Go(t.accept)
	port := ln.Addr().(*net.TCPAddr).AddrPort().Port()
	return t, netip.AddrPortFrom(localIP(bind.Addr(), remote), port), nil
}

func (t *tcp) accept() {
	for {
		c, err := t.ln.Accept()
		if err != nil {
			return // the listener was closed
		}
		t.add(c)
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
		if errors.Is(err, net.ErrClosed) { // by the UA
			if len(data) == 0 {
				return
			}
			err = io.ErrUnexpectedEOF
		}
		t.incoming <- received{data: data, src: peerOf(c), dst: localOf(c), closed: err}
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
	c, err := t.dial(ctx, "tcp4", dst.String())
	if err != nil {
		return fmt.Errorf("cannot connect: %w", err)
	}
	t.add(c)
	return nil
}

func (t *tcp) send(data []byte, dst netip.AddrPort) (netip.AddrPort, error) {
	c := t.connTo(dst)
	if c == nil {
		return netip.AddrPort{}, errors.New("the connection is closed")
	}
	_ = c.SetWriteDeadline(time.Now().Add(writeTimeout)) // when it fails, so does Write
	if _, err := c.Write(data); err != nil {
		t.drop(c) // the peer may have part of the message
		return netip.AddrPort{}, err
	}
	return localOf(c), nil
}

func (t *tcp) receive() (received, bool) {
	r, ok := <-t.incoming
	return r, ok
}

func (t *tcp) close() {
	_ = t.ln.Close()
	t.mu.Lock()
	t.open = false
	for _, c := range t.conns {
		_ = c.Close()
	}
	t.mu.Unlock()
	t.wg.Wait()
	close(t.incoming)
}

func peerOf(c net.Conn) netip.AddrPort  { return c.RemoteAddr().(*net.TCPAddr).AddrPort() }
func localOf(c net.Conn) netip.AddrPort { return c.LocalAddr().(*net.TCPAddr).AddrPort() }
