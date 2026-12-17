package sip

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func msg(s string) string {
	return strings.ReplaceAll(s, "\n", "\r\n")
}

// In the spirit of RFC 4475 section 3.1.1.1 (wsinv): compact names, odd
// spacing, folded lines, several Vias on one line, quoted display names
// holding commas and angle brackets.
var torture = msg(`INVITE sip:vivekg@chair-dnrc.example.com;unknownparam SIP/2.0
TO :
 sip:vivekg@chair-dnrc.example.com ;   tag    = 1918181833n
from   : "J Rosenberg \\\"" <sip:jdrosen@example.com>
  ;
  tag = 98asjd8
MaX-fOrWaRdS: 0068
Call-ID:0ha0isndaksdj@192.0.2.1
v: SIP/2.0/UDP 192.0.2.2;branch=z9hG4bKkdjuw, SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKold
cseq: 0009
  INVITE
m: "Quoted string \"\"" <sip:jdrosen@example.com> ; newparam = newvalue ;
  secondparam ; q = 0.33
f: "Doe, John <boss>" <sip:john@example.com>;tag=abc
l: 0

`)

func TestParseAndPreserve(t *testing.T) {
	m, err := Parse([]byte(torture))
	if err != nil {
		t.Fatal(err)
	}
	if got := m.String(); got != torture {
		t.Errorf("wire form changed:\n got: %q\nwant: %q", got, torture)
	}
	if len(m.Values("Via")) != 2 || len(m.Values("From")) != 2 {
		t.Fatal("expected two Vias and two From values")
	}
	checks := []struct{ name, got, want string }{
		{"Call-ID", m.CallID(), "0ha0isndaksdj@192.0.2.1"},
		{"method", m.Method(), "INVITE"},
		{"request URI", m.RequestURI(), "sip:vivekg@chair-dnrc.example.com;unknownparam"},
		{"To tag", m.ToTag(), "1918181833n"},
		{"top branch", m.Branch(), "z9hG4bKkdjuw"},
		{"second Via", m.Values("Via")[1], "SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bKold"},
		{"Contact URI", m.ContactURI(), "sip:jdrosen@example.com"},
		{"Max-Forwards", m.Get("max-forwards"), "0068"},
		{"first From (folded)", m.Get("From"), `"J Rosenberg \\\"" <sip:jdrosen@example.com> ; tag = 98asjd8`},
		{"From tag", m.FromTag(), "98asjd8"},
		{"user in quoted name", URIUser(AddrURI(m.Values("f")[1])), "john"},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %q, want %q", c.name, c.got, c.want)
		}
	}
	if n, method := m.CSeq(); n != 9 || method != "INVITE" {
		t.Errorf("CSeq = %d %s, want 9 INVITE", n, method)
	}
}

// A request and its responses share a TxKey; its CANCEL, its ACK and a
// fork's copy (another branch) do not.
func TestTxKey(t *testing.T) {
	inv, err := Parse([]byte(routedInvite))
	if err != nil {
		t.Fatal(err)
	}
	want := TxKey{CallID: inv.CallID(), CSeq: 7, Method: "INVITE", Branch: inv.Branch()}
	if got := inv.TxKey(); got != want {
		t.Errorf("INVITE key %+v, want %+v", got, want)
	}
	if got := NewResponse(inv, 180, "", "t").TxKey(); got != want {
		t.Errorf("180 key %+v, want the INVITE's %+v", got, want)
	}
	fork := inv.Clone()
	fork.Set("Via", strings.Replace(inv.Get("Via"), inv.Branch(), "z9hG4bKfork", 1))
	for name, m := range map[string]*Message{"CANCEL": NewCancel(inv), "ACK": NewAck(inv, NewResponse(inv, 487, "", "t"), inv.Branch()), "fork": fork} {
		if m.TxKey() == want {
			t.Errorf("%s shares the INVITE's key %+v", name, want)
		}
	}
}

func TestContentLength(t *testing.T) {
	m, err := Parse([]byte("SIP/2.0 200 OK\r\nContent-Length: 3\r\n\r\nabcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if string(m.Body) != "abc" {
		t.Errorf("body = %q, want it cut to Content-Length", m.Body)
	}
	if _, err := Parse([]byte("SIP/2.0 200 OK\r\nContent-Length: 30\r\n\r\nabc")); err == nil {
		t.Error("want an error when the body is shorter than Content-Length")
	}
	m, err = ParseText([]byte("SIP/2.0 200 OK\r\nContent-Length: 30\r\n\r\nabc"))
	if err != nil || string(m.Body) != "abc" {
		t.Errorf("ParseText must ignore Content-Length: body %q, err %v", m.Body, err)
	}
}

// invite with a pre-loaded route and credentials, as a UAC sends it.
var routedInvite = msg(`INVITE sip:bob@biloxi.example.com SIP/2.0
Via: SIP/2.0/UDP client.atlanta.example.com:5060;branch=z9hG4bK74bf9;rport
Max-Forwards: 70
Route: <sip:ss1.atlanta.example.com;lr>
From: Alice <sip:alice@atlanta.example.com>;tag=9fxced76sl
To: Bob <sip:bob@biloxi.example.com>
Call-ID: 3848276298220188511@atlanta.example.com
CSeq: 7 INVITE
Proxy-Authorization: Digest username="alice", realm="atlanta.example.com"
Contact: <sip:alice@client.atlanta.example.com>
Content-Length: 0

`)

func TestCallRequests(t *testing.T) {
	inv, err := Parse([]byte(routedInvite))
	if err != nil {
		t.Fatal(err)
	}
	routes := []string{"<sip:ss1.atlanta.example.com;lr>", "<sip:ss2.biloxi.example.com;lr>"}
	reversedRoutes := []string{routes[1], routes[0]}
	inv.Add("Record-Route", strings.Join(routes, ", "))

	busy := NewResponse(inv, 487, "", "314159")
	ok := NewResponse(inv, 200, "", "314159")
	ok.Add("Contact", "<sip:bob@client.biloxi.example.com>")

	const ackBranch = "z9hG4bKnew"
	const uacVia = "SIP/2.0/UDP client.atlanta.example.com:5060;branch=z9hG4bKa"
	const uasVia = "SIP/2.0/UDP client.biloxi.example.com:5060;branch=z9hG4bKb"
	inviteVia := inv.Get("Via")
	ackVia := strings.Replace(inviteVia, inv.Branch(), ackBranch, 1)
	caller, callee := inv.Get("From"), ok.Get("To")

	for _, tt := range []struct {
		name                          string
		request                       *Message
		method, target, via, from, to string
		cseq                          int
		routes                        []string
		credentials                   string
	}{
		{"CANCEL", NewCancel(inv),
			"CANCEL", inv.RequestURI(), inviteVia, caller, inv.Get("To"), 7, inv.Values("Route"), ""},
		{"ACK of 487", NewAck(inv, busy, ackBranch),
			"ACK", inv.RequestURI(), inviteVia, caller, busy.Get("To"), 7, inv.Values("Route"), ""},
		{"ACK of 200", NewAck(inv, ok, ackBranch),
			"ACK", ok.ContactURI(), ackVia, caller, callee, 7, reversedRoutes, inv.Get("Proxy-Authorization")},
		{"UAC BYE", NewBye(inv, ok, true, uacVia, 8),
			"BYE", ok.ContactURI(), uacVia, caller, callee, 8, reversedRoutes, ""},
		{"UAS BYE", NewBye(inv, ok, false, uasVia, 1),
			"BYE", inv.ContactURI(), uasVia, callee, caller, 1, routes, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := tt.request
			for _, check := range []struct{ field, got, want string }{
				{"method", m.Method(), tt.method},
				{"Request-URI", m.RequestURI(), tt.target},
				{"Via", m.Get("Via"), tt.via},
				{"From", m.Get("From"), tt.from},
				{"To", m.Get("To"), tt.to},
				{"Call-ID", m.CallID(), inv.CallID()},
				{"CSeq", m.Get("CSeq"), fmt.Sprintf("%d %s", tt.cseq, tt.method)},
				{"Max-Forwards", m.Get("Max-Forwards"), "70"},
				{"Proxy-Authorization", m.Get("Proxy-Authorization"), tt.credentials},
			} {
				if check.got != check.want {
					t.Errorf("%s = %q, want %q", check.field, check.got, check.want)
				}
			}
			if got := m.Values("Route"); !slices.Equal(got, tt.routes) {
				t.Errorf("Route = %q, want %q", got, tt.routes)
			}
		})
	}
}

func TestDigestResponse(t *testing.T) {
	for _, c := range []struct {
		name      string
		challenge digestChallenge
		password  string
		cnonce    string
		want      string
	}{
		{"RFC 2617 section 3.5", digestChallenge{realm: "testrealm@host.com", nonce: "dcd98b7102dd2f0e8b11d0f600bfb0c093", qop: true},
			"Circle Of Life", "0a4f113b", "6629fae49393a05397450978507c4ef1"},
		{"RFC 7616 section 3.9.1, MD5", digestChallenge{realm: "http-auth@example.org", nonce: "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", qop: true},
			"Circle of Life", "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ", "8ca523f5e9506fed4657c9700eebdbec"},
	} {
		if got := c.challenge.response("GET", "/dir/index.html", "Mufasa", c.password, c.cnonce); got != c.want {
			t.Errorf("%s: response %s, want %s", c.name, got, c.want)
		}
	}
}

func TestAuthorize(t *testing.T) {
	invite := func() *Message {
		m, _ := Parse([]byte(routedInvite))
		return m
	}
	challenge := func(status, headers string) *Message {
		m, err := Parse([]byte(msg("SIP/2.0 " + status + "\nVia: SIP/2.0/UDP a;branch=z9hG4bK1\nCSeq: 1 INVITE\n" + headers + "Content-Length: 0\n\n")))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}

	// A 407 with qop and opaque: Proxy-Authorization.
	req := invite()
	c407 := challenge("407 Proxy Authentication Required", `Proxy-Authenticate: Digest realm="biloxi.example.com", nonce="n1", opaque="o1", algorithm=MD5, qop="auth,auth-int"`+"\n")
	if err := Authorize(req, c407, "alice", "secret"); err != nil {
		t.Fatal(err)
	}
	got := req.Get("Proxy-Authorization")
	_, after, _ := strings.Cut(got, `cnonce="`)
	cnonce, _, _ := strings.Cut(after, `"`)
	parsed := digestChallenge{realm: "biloxi.example.com", nonce: "n1", qop: true}
	want := fmt.Sprintf(`Digest username="alice", realm="biloxi.example.com", nonce="n1", uri="sip:bob@biloxi.example.com", response="%s", algorithm=MD5, opaque="o1", qop=auth, nc=00000001, cnonce="%s"`,
		parsed.response("INVITE", "sip:bob@biloxi.example.com", "alice", "secret", cnonce), cnonce)
	if got != want || len(cnonce) != 16 {
		t.Errorf("Proxy-Authorization:\n got %s\nwant %s", got, want)
	}

	// A 401 without qop or algorithm: Authorization, which replaces the
	// earlier one; the first supported challenge wins, after SHA-256 (RFC
	// 8760) and AKA ones.
	c401 := challenge("401 Unauthorized", "WWW-Authenticate: Digest realm=\"r\", nonce=\"n1\", algorithm=SHA-256\n"+
		"WWW-Authenticate: Digest realm=\"r\", nonce=\"n2\", algorithm=AKAv1-MD5\nWWW-Authenticate: Digest realm=\"r\", nonce=\"n3\"\n")
	req.Set("Authorization", "old")
	if err := Authorize(req, c401, "alice", "secret"); err != nil {
		t.Fatal(err)
	}
	plain := digestChallenge{realm: "r", nonce: "n3"}
	want = fmt.Sprintf(`Digest username="alice", realm="r", nonce="n3", uri="sip:bob@biloxi.example.com", response="%s", algorithm=MD5`,
		plain.response("INVITE", "sip:bob@biloxi.example.com", "alice", "secret", ""))
	if got := req.Values("Authorization"); len(got) != 1 || got[0] != want {
		t.Errorf("Authorization:\n got %q\nwant %s", got, want)
	}

	unsupported := challenge("401 Unauthorized", "WWW-Authenticate: Digest realm=\"r\", nonce=\"n\", algorithm=SHA-256\n")
	if err := Authorize(invite(), unsupported, "alice", "secret"); err == nil {
		t.Error("authorize accepted a challenge without supported digest credentials")
	}
}
