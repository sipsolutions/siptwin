package ua

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
)

// The values of Options.Transport.
const (
	UDP = "udp"
	TCP = "tcp"
	TLS = "tls"
)

// transport carries the SIP messages of one UA. The reader goroutine calls
// receive; send may be called from several goroutines at once.
type transport interface {
	// connect makes sure that send can reach dst. Only it may wait for the
	// peer to accept a connection.
	connect(ctx context.Context, dst netip.AddrPort) error
	// send returns the address the message left from.
	send(data []byte, dst netip.AddrPort) (src netip.AddrPort, err error)
	// receive waits for a message. ok is false once the transport is closed.
	receive() (r received, ok bool)
	close()
}

// received is one message as it came, or the end of a connection: closed
// says why, and data holds what came of a message cut short.
type received struct {
	data     []byte
	src, dst netip.AddrPort
	closed   error
}

// reason says what broke a connection, or "" when the peer just closed it.
func (r received) reason() string {
	if errors.Is(r.closed, io.EOF) {
		return ""
	}
	text := r.closed.Error()
	if line, _, _ := strings.Cut(string(r.data), "\n"); line != "" {
		text += fmt.Sprintf(" after %.80q", strings.TrimSpace(line))
	}
	return text
}

// listen opens a transport on bind. It also returns the address the UA
// writes in messages.
func listen(opts Options, bind, remote netip.AddrPort) (transport, netip.AddrPort, error) {
	switch opts.Transport {
	case TCP:
		return listenTCP(bind, remote, nil)
	case TLS:
		config, err := tlsConfig(opts.TLS, localIP(bind.Addr(), remote))
		if err != nil {
			return nil, netip.AddrPort{}, err
		}
		return listenTCP(bind, remote, config)
	}
	return listenUDP(bind, remote)
}

// udp is an unconnected socket: each datagram is one message, from and to
// any address.
type udp struct {
	conn  *net.UDPConn
	local netip.AddrPort
	buf   []byte
}

func listenUDP(bind, remote netip.AddrPort) (*udp, netip.AddrPort, error) {
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(bind))
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	port := conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	t := &udp{
		conn:  conn,
		local: netip.AddrPortFrom(localIP(bind.Addr(), remote), port),
		buf:   make([]byte, 65536), // a large INVITE must never be truncated
	}
	return t, t.local, nil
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

func unmapped(a netip.AddrPort) netip.AddrPort { return netip.AddrPortFrom(a.Addr().Unmap(), a.Port()) }

func (t *udp) connect(context.Context, netip.AddrPort) error { return nil }

func (t *udp) send(data []byte, dst netip.AddrPort) (netip.AddrPort, error) {
	_, err := t.conn.WriteToUDPAddrPort(data, dst)
	return t.local, err
}

func (t *udp) receive() (received, bool) {
	n, src, err := t.conn.ReadFromUDPAddrPort(t.buf)
	if err != nil {
		return received{}, false
	}
	return received{data: bytes.Clone(t.buf[:n]), src: unmapped(src), dst: t.local}, true
}

func (t *udp) close() { _ = t.conn.Close() }
