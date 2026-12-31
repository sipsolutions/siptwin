package ua

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sipsolutions/siptwin/internal/sip"
)

// peer is the SUT's end of a TCP or TLS connection: it sees every message, and
// sends only what the test tells it to.
type peer struct {
	t    *testing.T
	conn net.Conn
	r    *bufio.Reader
}

func newPeer(t *testing.T, conn net.Conn, err error) *peer {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return &peer{t: t, conn: conn, r: bufio.NewReader(conn)}
}

// next returns the next message, which must be what: a method or a status.
func (p *peer) next(what string) *sip.Message {
	p.t.Helper()
	p.conn.SetReadDeadline(time.Now().Add(time.Second))
	data, err := sip.ReadMessage(p.r)
	if err != nil {
		p.t.Fatalf("no %s came: %v", what, err)
	}
	m, err := sip.Parse(data)
	if err != nil {
		p.t.Fatal(err)
	}
	if key(m) != what {
		p.t.Fatalf("got %s, want %s", m.Summary(), what)
	}
	return m
}

// none checks that the connection stays open and brings nothing within d.
func (p *peer) none(d time.Duration, why string) {
	p.t.Helper()
	p.conn.SetReadDeadline(time.Now().Add(d))
	data, err := sip.ReadMessage(p.r)
	if timeout, ok := err.(net.Error); !ok || !timeout.Timeout() {
		p.t.Errorf("got %q, %v: %s", data, err, why)
	}
}

func (p *peer) send(text string) {
	p.t.Helper()
	if _, err := p.conn.Write([]byte(text)); err != nil {
		p.t.Fatal(err)
	}
}

// tcpUA starts a UA whose remote is a listener that plays the SUT, and
// returns the closed connections the UA reports.
func tcpUA(t *testing.T) (*UA, *net.TCPListener, chan Event) {
	t.Helper()
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	closed := make(chan Event, 10)
	a, err := New(Options{
		Name: "alice", Transport: TCP, Bind: "127.0.0.1:0", Remote: ln.Addr().String(),
		AutoRetransmit: true, T1: 20 * time.Millisecond, T2: 80 * time.Millisecond,
		OnEvent: func(e Event) {
			if e.Kind == Closed {
				closed <- e
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(a.Close)
	return a, ln, closed
}

func accept(t *testing.T, ln *net.TCPListener) *peer {
	t.Helper()
	ln.SetDeadline(time.Now().Add(time.Second))
	conn, err := ln.Accept()
	return newPeer(t, conn, err)
}

// dial opens a connection of the SUT's own to the UA.
func dial(t *testing.T, a *UA) *peer {
	t.Helper()
	conn, err := net.Dial("tcp4", a.LocalAddr().String())
	return newPeer(t, conn, err)
}

func waitClosed(t *testing.T, closed chan Event) {
	t.Helper()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("the end of the connection was not reported")
	}
}

// TestTCPRepeats checks that a 2xx to an INVITE is repeated, and that
// requests and failure responses are not.
func TestTCPRepeats(t *testing.T) {
	alice, ln, _ := tcpUA(t)
	send(t, alice, request(t, alice, "INVITE", 1, ""))
	out := accept(t, ln)
	out.next("INVITE")
	out.none(100*time.Millisecond, "an INVITE goes once")

	in := dial(t, alice)
	for _, code := range []int{486, 200} {
		alice.NewCall()
		in.send(request(t, alice, "INVITE", 1, "").String())
		reply(t, alice, expect(t, alice, Spec{Want: []string{"INVITE"}}), code)
		in.next(strconv.Itoa(code))
	}
	for range 3 {
		in.next("200") // never the 486
	}
}

// TestTCPConnections follows a UA whose SUT uses the UA's connection, opens
// its own and closes them.
func TestTCPConnections(t *testing.T) {
	alice, ln, closed := tcpUA(t)
	message := func(cseq int) *peer {
		t.Helper()
		m := request(t, alice, "MESSAGE", cseq, "")
		send(t, alice, m)
		p := accept(t, ln)
		p.next("MESSAGE")
		// Two messages in one write, with a keepalive before them.
		p.send("\r\n\r\n" + response(m, 100).String() + response(m, 200).String())
		expect(t, alice, Spec{Want: []string{"100"}})
		expect(t, alice, Spec{Want: []string{"200"}})
		return p
	}

	first := message(1)
	own := dial(t, alice)
	own.send(request(t, alice, "INFO", 1, "").String())
	reply(t, alice, expect(t, alice, Spec{Want: []string{"INFO"}}), 200)
	own.next("200")
	first.none(50*time.Millisecond, "a response goes on the connection of its request")

	first.conn.Close()
	waitClosed(t, closed)
	message(2) // on a new connection

	own.send(strings.Replace(request(t, alice, "INFO", 2, "").String(), "Content-Length: 0\r\n", "", 1))
	waitClosed(t, closed)
}

// TestTLS checks that a UA given no certificate presents one of its own, to
// a SUT that names another CA.
func TestTLS(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cert, err := selfSigned()
	if err != nil {
		t.Fatal(err)
	}
	subject, err := asn1.Marshal(pkix.Name{CommonName: "SBC CA"}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	otherCA := x509.NewCertPool()
	otherCA.AddCert(&x509.Certificate{RawSubject: subject})
	alice, err := New(Options{
		Name: "alice", Transport: TLS, TLS: &tls.Config{InsecureSkipVerify: true},
		Bind: "127.0.0.1:0", Remote: ln.Addr().String(), AutoRetransmit: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer alice.Close()

	accepted := make(chan *tls.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			close(accepted)
			return
		}
		c := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert, ClientCAs: otherCA})
		_ = c.Handshake() // reported by the first read
		accepted <- c
	}()
	m := request(t, alice, "MESSAGE", 1, "")
	send(t, alice, m)
	out := newPeer(t, <-accepted, nil)
	out.next("MESSAGE")
	out.send(response(m, 200).String())
	expect(t, alice, Spec{Want: []string{"200"}})
}
