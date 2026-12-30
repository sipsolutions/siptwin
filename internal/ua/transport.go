package ua

import (
	"bytes"
	"net"
	"net/netip"
)

// transport carries the SIP messages of one UA. The reader goroutine calls
// receive; send may be called from several goroutines at once.
type transport interface {
	name() string // as Via names it, such as "UDP"
	send(message []byte, dst netip.AddrPort) error
	receive() (message []byte, src netip.AddrPort, err error) // fails once the transport is closed
	close() error
}

// udp is an unconnected socket: each datagram is one message, from and to
// any address.
type udp struct {
	conn *net.UDPConn
	buf  []byte
}

// listenUDP opens a socket on bind. It also returns the address the UA
// writes in messages.
func listenUDP(bind, remote netip.AddrPort) (*udp, netip.AddrPort, error) {
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(bind))
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	port := conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	t := &udp{conn: conn, buf: make([]byte, 65536)} // a large INVITE must never be truncated
	return t, netip.AddrPortFrom(localIP(bind.Addr(), remote), port), nil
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

func (t *udp) name() string { return "UDP" }

func (t *udp) send(message []byte, dst netip.AddrPort) error {
	_, err := t.conn.WriteToUDPAddrPort(message, dst)
	return err
}

func (t *udp) receive() ([]byte, netip.AddrPort, error) {
	n, src, err := t.conn.ReadFromUDPAddrPort(t.buf)
	if err != nil {
		return nil, netip.AddrPort{}, err
	}
	return bytes.Clone(t.buf[:n]), netip.AddrPortFrom(src.Addr().Unmap(), src.Port()), nil
}

func (t *udp) close() error { return t.conn.Close() }
