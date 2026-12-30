package ua

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"net"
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

func waitClosed(t *testing.T, closed chan Event, reason string) {
	t.Helper()
	select {
	case e := <-closed:
		if e.Text != reason {
			t.Errorf("closed: %q, want %q", e.Text, reason)
		}
	case <-time.After(time.Second):
		t.Fatal("the end of the connection was not reported")
	}
}

// TestTCPRepeats checks that only a 2xx to an INVITE and a reliable
// provisional response are repeated.
func TestTCPRepeats(t *testing.T) {
	alice, ln, _ := tcpUA(t)
	send(t, alice, request(t, alice, "INVITE", 1, ""))
	out := accept(t, ln)
	out.next("INVITE")
	out.none(150*time.Millisecond, "an INVITE goes once")
	send(t, alice, request(t, alice, "MESSAGE", 2, ""))
	out.next("MESSAGE")
	out.none(150*time.Millisecond, "a MESSAGE goes once")

	in := dial(t, alice)
	alice.NewCall()
	rejected := request(t, alice, "INVITE", 1, "")
	in.send(rejected.String())
	reply(t, alice, expect(t, alice, Spec{Want: []string{"INVITE"}}), 486)
	in.next("486")
	in.none(150*time.Millisecond, "a failure response goes once")

	alice.NewCall()
	inv := request(t, alice, "INVITE", 1, "")
	in.send(inv.String())
	expect(t, alice, Spec{Want: []string{"INVITE"}})
	ringing := sip.NewResponse(inv, 183, "", alice.Tag())
	ringing.Set("Content-Length", "0")
	ringing.Set("Require", "100rel")
	ringing.Set("RSeq", "1")
	send(t, alice, ringing)
	for range 3 {
		in.next("183")
	}
	reply(t, alice, inv, 200)
	ok := in.next("200")
	for range 3 {
		in.next("200")
	}
	ack := sip.NewAck(inv, ok, sip.NewBranch(), nil)
	ack.UpdateContentLength()
	in.send(ack.String())
	expect(t, alice, Spec{Want: []string{"ACK"}})
	in.none(150*time.Millisecond, "the ACK stops the repeats of the 200")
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
	waitClosed(t, closed, "")
	message(2) // on a new connection

	own.send(strings.Replace(request(t, alice, "INFO", 2, "").String(), "Content-Length: 0\r\n", "", 1))
	waitClosed(t, closed, `no Content-Length after "INFO sip:bob@example.com SIP/2.0"`)
	if err := alice.ExpectNone(t.Context(), 50*time.Millisecond); err != nil {
		t.Error(err)
	}
}

// TestTLS checks that a UA given no certificate presents its own, to a SUT
// that asks for one from another CA and on a connection the SUT opens.
func TestTLS(t *testing.T) {
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cert, err := selfSigned(ln.Addr().(*net.TCPAddr).AddrPort().Addr())
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	trusted := x509.NewCertPool()
	trusted.AddCert(leaf)
	alice, err := New(Options{
		Name: "alice", Transport: TLS, TLS: &tls.Config{RootCAs: trusted},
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
		c := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert, ClientCAs: trusted})
		_ = c.Handshake() // reported by the first read
		accepted <- c
	}()
	m := request(t, alice, "MESSAGE", 1, "")
	send(t, alice, m)
	theirs := <-accepted
	out := newPeer(t, theirs, nil)
	out.next("MESSAGE")
	out.send(response(m, 200).String())
	expect(t, alice, Spec{Want: []string{"200"}})

	conn, err := tls.Dial("tcp4", alice.LocalAddr().String(), &tls.Config{InsecureSkipVerify: true})
	in := newPeer(t, conn, err)
	in.send(request(t, alice, "INFO", 1, "").String())
	reply(t, alice, expect(t, alice, Spec{Want: []string{"INFO"}}), 200)
	in.next("200")

	presented, served := theirs.ConnectionState().PeerCertificates[0], conn.ConnectionState().PeerCertificates[0]
	if !presented.Equal(served) || presented.VerifyHostname("127.0.0.1") != nil {
		t.Errorf("certificates of %v and %v, want one for 127.0.0.1", presented.IPAddresses, served.IPAddresses)
	}
}
