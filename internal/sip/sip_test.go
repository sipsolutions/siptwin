package sip

import (
	"bufio"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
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
		{"host of the request URI", URIHost(m.RequestURI()), "chair-dnrc.example.com"},
		{"host without its port", URIHost("sip:bob@10.0.0.2:5060;transport=udp"), "10.0.0.2"},
		{"host without a user", URIHost("sip:example.com"), "example.com"},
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

// TestReadMessage reads each stream at once, then one byte at a time.
func TestReadMessage(t *testing.T) {
	const (
		info    = "INFO sip:bob@example.com SIP/2.0\r\nContent-Length: 6\r\n\r\na\r\n\r\nb"
		ok      = "SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n"
		folded  = "SIP/2.0 200 OK\r\nl :\r\n 3\r\n\r\nabc"
		bareLF  = "SIP/2.0 200 OK\nContent-Length: 3\n\nabc"
		notSIP  = "hello\r\nContent-Length: 3\r\n\r\nabc"
		missing = "SIP/2.0 200 OK\r\nCSeq: 1 INFO\r\n\r\n"
		bad     = "SIP/2.0 200 OK\r\nContent-Length: -1\r\n\r\n"
		large   = "SIP/2.0 200 OK\r\nContent-Length: 2000000\r\n\r\n"
	)
	endless := strings.Repeat("a", maxStreamMessage)
	for _, c := range []struct {
		name, stream string
		want         []string // the messages, without the line ends between them
		err          string
	}{
		{"two messages", info + ok, []string{info, ok}, "EOF"},
		{"line ends between messages", "\r\n\r\n" + ok + "\r\n" + info + "\r\n", []string{ok, info}, "EOF"},
		{"compact and folded Content-Length", folded + ok, []string{folded, ok}, "EOF"},
		{"bare line feeds", bareLF + ok, []string{bareLF, ok}, "EOF"},
		{"not SIP but framed", notSIP + ok, []string{notSIP, ok}, "EOF"},
		{"no Content-Length", ok + missing + ok, []string{ok, missing}, "no Content-Length"},
		{"bad Content-Length", bad + ok, []string{bad}, `bad Content-Length "-1"`},
		{"body too large", large + ok, []string{large}, "body of 2000000 bytes is too large"},
		{"endless headers", endless + ok, []string{endless}, "no end of headers in 1048576 bytes"},
		{"end in the headers", ok + "SIP/2.0 200", []string{ok, "SIP/2.0 200"}, "unexpected EOF"},
		{"end in the body", info[:len(info)-2], []string{info[:len(info)-2]}, "unexpected EOF"},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, stream := range []io.Reader{strings.NewReader(c.stream), iotest.OneByteReader(strings.NewReader(c.stream))} {
				r := bufio.NewReader(stream)
				var got []string
				var read strings.Builder
				var err error
				for err == nil {
					var b []byte
					b, err = ReadMessage(r)
					read.Write(b)
					if strings.TrimSpace(string(b)) != "" {
						got = append(got, string(b))
					}
				}
				if !slices.Equal(got, c.want) {
					t.Errorf("messages:\n got %.300q\nwant %.300q", got, c.want)
				}
				if err.Error() != c.err {
					t.Errorf("error %q, want %q", err, c.err)
				}
				if err == io.EOF && read.String() != c.stream {
					t.Errorf("read %q, want every byte of the stream", read.String())
				}
			}
		})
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

	reinvite := NewInDialog("INVITE", inv, ok, true, ok.ContactURI(), uacVia, 8)
	moved := NewResponse(reinvite, 200, "", "314159")
	moved.Add("Contact", "<sip:bob@moved.example.org>")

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
		{"ACK of 487", NewAck(inv, busy, ackBranch, nil),
			"ACK", inv.RequestURI(), inviteVia, caller, busy.Get("To"), 7, inv.Values("Route"), ""},
		{"ACK of 200", NewAck(inv, ok, ackBranch, nil),
			"ACK", ok.ContactURI(), ackVia, caller, callee, 7, reversedRoutes, inv.Get("Proxy-Authorization")},
		{"ACK of a re-INVITE after a target refresh", NewAck(reinvite, moved, ackBranch, ok.RouteSet()),
			"ACK", moved.ContactURI(), WithHeaderParam(uacVia, "branch", ackBranch), caller, callee, 8, reversedRoutes, ""},
		{"UAC BYE", NewInDialog("BYE", inv, ok, true, ok.ContactURI(), uacVia, 8),
			"BYE", ok.ContactURI(), uacVia, caller, callee, 8, reversedRoutes, ""},
		{"UAS BYE", NewInDialog("BYE", inv, ok, false, inv.ContactURI(), uasVia, 1),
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

const (
	rfc7616Realm  = "http-auth@example.org"
	rfc7616Nonce  = "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v"
	rfc7616Cnonce = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ"
)

func TestDigestResponse(t *testing.T) {
	for _, c := range []struct {
		name      string
		challenge digestChallenge
		password  string
		cnonce    string
		want      string
	}{
		{"RFC 2617 section 3.5", digestChallenge{realm: "testrealm@host.com", nonce: "dcd98b7102dd2f0e8b11d0f600bfb0c093", qop: true, algorithm: "MD5"},
			"Circle Of Life", "0a4f113b", "6629fae49393a05397450978507c4ef1"},
		{"RFC 7616 section 3.9.1, MD5", digestChallenge{realm: rfc7616Realm, nonce: rfc7616Nonce, qop: true, algorithm: "MD5"},
			"Circle of Life", rfc7616Cnonce, "8ca523f5e9506fed4657c9700eebdbec"},
		{"RFC 7616 section 3.9.1, SHA-256", digestChallenge{realm: rfc7616Realm, nonce: rfc7616Nonce, qop: true, algorithm: "SHA-256"},
			"Circle of Life", rfc7616Cnonce, "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1"},
		{"RFC 7616 section 3.9.1 inputs, SHA-512-256 from Python's hashlib", digestChallenge{realm: rfc7616Realm, nonce: rfc7616Nonce, qop: true, algorithm: "SHA-512-256"},
			"Circle of Life", rfc7616Cnonce, "430d05014cecc49cab6fbe03176d41a1da86cbfe24a16580e22aaad928d960d0"},
	} {
		if got := c.challenge.response("GET", "/dir/index.html", "Mufasa", c.password, "00000001", c.cnonce); got != c.want {
			t.Errorf("%s: response %s, want %s", c.name, got, c.want)
		}
	}
}

func TestParseChallenge(t *testing.T) {
	for _, params := range []string{
		`realm="r"`,
		`nonce="n"`,
		`realm, nonce="n"`,
		`realm="r", nonce`,
		`realm="r", nonce= `,
		`realm="r", nonce="n`,
		`realm="r", nonce="n\"`,
		`realm="r", nonce="n"extra`,
		`realm="r", nonce="n", algorithm=`,
		`realm="r", nonce="n", algorithm=""`,
		`realm="r", nonce="n", qop="auth-int"`,
	} {
		if _, ok := parseChallenge("Digest " + params); ok {
			t.Errorf("accepted Digest %s", params)
		}
	}

	c, ok := parseChallenge(`Digest realm="", nonce="", opaque=""`)
	if !ok || c.realm != "" || c.nonce != "" || !c.hasOpaque || c.opaque != "" {
		t.Errorf("quoted empty values: got %+v, ok=%t", c, ok)
	}
	c, ok = parseChallenge(`Digest realm="r", nonce="n", opaque="a\",b"`)
	if !ok || c.opaque != `a\",b` {
		t.Errorf("quoted opaque: got %q, ok=%t", c.opaque, ok)
	}
}

// TestVerify checks that Verify accepts valid credentials and identifies
// mismatches after edits. Cases without headers use a SHA-256 challenge.
func TestVerify(t *testing.T) {
	invite := func() *Message {
		m, _ := Parse([]byte(routedInvite))
		return m
	}
	challenge := func(code int, headers string) *Message {
		resp := NewResponse(invite(), code, "", "t1")
		if headers == "" {
			if err := Challenge(resp, "lab", "SHA-256"); err != nil {
				t.Fatal(err)
			}
			return resp
		}
		for line := range strings.SplitSeq(strings.TrimSpace(headers), "\n") {
			resp.Add("WWW-Authenticate", line)
		}
		return resp
	}

	for _, code := range []int{401, 407} {
		for _, algorithm := range []string{"MD5", "SHA-256", "sha-512-256"} {
			ch := NewResponse(invite(), code, "", "t1")
			if err := Challenge(ch, "lab", algorithm); err != nil {
				t.Fatal(err)
			}
			req := invite()
			if err := Authorize(req, ch, "alice", "secret"); err != nil {
				t.Fatal(err)
			}
			if err := Verify(req, ch, "alice", "secret"); err != nil {
				t.Errorf("%d %s: %v", code, algorithm, err)
			}
		}
	}

	for _, c := range []struct {
		name, headers, old, new, password, want string
	}{
		{"MD5 without qop", `Digest realm="lab", nonce="n1"`, "", "", "secret", ""},
		{"after a challenge siptwin cannot answer", "Digest realm=\"lab\", nonce=\"n0\", algorithm=AKAv1-MD5\nDigest realm=\"lab\", nonce=\"n1\"", "", "", "secret", ""},
		{"password", "", "", "", "other", "Authorization: the response does not match the password of alice"},
		{"username", "", `username="alice"`, `username="bob"`, "secret", `Authorization: username "bob", want "alice"`},
		{"realm", "", `realm="lab"`, `realm="other"`, "secret", `Authorization: realm "other", want "lab"`},
		{"algorithm", "", "algorithm=SHA-256", "algorithm=MD5", "secret", "Authorization: algorithm MD5, want SHA-256"},
		{"qop", "", "qop=auth,", "qop=auth-int,", "secret", `Authorization: qop "auth-int", want auth`},
		{"nc", "", "nc=00000001", "nc=1", "secret", `Authorization: nc "1", want 8 lower-case hex digits`},
		{"qop without offer", `Digest realm="lab", nonce="n1"`, "algorithm=MD5", `algorithm=MD5, qop=auth`, "secret", `Authorization: qop "auth", but the challenge offers none`},
		{"uri", "", "uri=", "url=", "secret", "Authorization: no uri parameter"},
		{"missing nonce", `Digest realm="lab", nonce="n1"`, `, nonce="n1"`, "", "secret", "Authorization: no nonce parameter"},
		{"opaque", `Digest realm="lab", nonce="n1", opaque="o1", qop="auth"`, `opaque="o1"`, `opaque="o2"`, "secret", `Authorization: opaque "o2", want "o1"`},
		{"nonce", `Digest realm="lab", nonce="n1", qop="auth"`, `nonce="n1"`, `nonce="n2"`, "secret", `Authorization: no challenge has the nonce "n2"`},
		{"no credentials", "", "Digest", "Basic", "secret", "Authorization has no Digest credentials"},
	} {
		ch := challenge(401, c.headers)
		req := invite()
		if err := Authorize(req, ch, "alice", "secret"); err != nil {
			t.Fatal(err)
		}
		if c.old != "" {
			req.Set("Authorization", strings.Replace(req.Get("Authorization"), c.old, c.new, 1))
		}
		err := Verify(req, ch, "alice", c.password)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: error %v, want %q", c.name, err, c.want)
		}
	}

	req := invite()
	if err := Verify(req, challenge(401, ""), "alice", "secret"); err == nil || err.Error() != "no Authorization header" {
		t.Errorf("no credentials: error %v", err)
	}
}

func TestVerifyMultipleRealms(t *testing.T) {
	req := &Message{StartLine: "INVITE sip:bob@example.com SIP/2.0"}
	challenge := NewResponse(req, 407, "", "t1")
	// A forking proxy combines both challenges in one 407. The retry
	// carries one set of credentials for each realm: authorizing for the
	// second realm keeps those for the first.
	for _, user := range []string{"alice", "bob"} {
		ch := NewResponse(req, 407, "", "t1")
		if err := Challenge(ch, user+".example.com", "SHA-256"); err != nil {
			t.Fatal(err)
		}
		if err := Authorize(req, ch, user, "secret"); err != nil {
			t.Fatal(err)
		}
		challenge.Add("Proxy-Authenticate", ch.Get("Proxy-Authenticate"))
	}
	for _, user := range []string{"alice", "bob"} {
		if err := Verify(req, challenge, user, "secret"); err != nil {
			t.Errorf("%s: %v", user, err)
		}
	}
	if err := Verify(req, challenge, "bob", "wrong"); err == nil || !strings.Contains(err.Error(), "password of bob") {
		t.Errorf("wrong password for bob: %v", err)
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

	// A 407 replaces stale Digest credentials in place, keeping other
	// realms and schemes.
	req := invite()
	atlanta := req.Get("Proxy-Authorization")
	const basic = `Basic realm="biloxi.example.com"`
	req.Add("Proxy-Authorization", `Digest realm="biloxi.example.com", nonce="stale"`)
	req.Add("Proxy-Authorization", basic)
	req.Add("Proxy-Authorization", `digest realm="biloxi.example.com", nonce="older"`)
	c407 := challenge("407 Proxy Authentication Required", `Proxy-Authenticate: Digest realm="biloxi.example.com", nonce="n1", opaque="o1", algorithm=MD5, qop="auth,auth-int"`+"\n")
	if err := Authorize(req, c407, "alice", "secret"); err != nil {
		t.Fatal(err)
	}
	values := req.Values("Proxy-Authorization")
	if len(values) != 3 || values[0] != atlanta || values[2] != basic {
		t.Fatalf("Proxy-Authorization %q, want %q, the new credentials, %q", values, atlanta, basic)
	}
	scheme, creds := DigestParams(values[1])
	if scheme != "Digest" || creds["realm"] != "biloxi.example.com" || creds["nonce"] != "n1" ||
		creds["uri"] != req.RequestURI() || creds["opaque"] != "o1" || creds["qop"] != "auth" ||
		creds["nc"] != "00000001" || creds["cnonce"] == "" {
		t.Errorf("unexpected credentials for the proxy: %v", creds)
	}
	if err := Verify(req, c407, "alice", "secret"); err != nil {
		t.Error(err)
	}

	// A 401 uses the first supported challenge (RFC 8760 section 2.4).
	for _, c := range []struct {
		name, headers, nonce, algorithm, qop string
	}{
		{"after AKA, SHA-256 without qop", "WWW-Authenticate: Digest realm=\"r\", nonce=\"n1\", algorithm=AKAv1-MD5\n" +
			"WWW-Authenticate: Digest realm=\"r\", nonce=\"n2\", algorithm=SHA-256\nWWW-Authenticate: Digest realm=\"r\", nonce=\"n3\"\n",
			"n2", "SHA-256", "auth"},
		{"no algorithm, no qop", "WWW-Authenticate: Digest realm=\"r\", nonce=\"n3\"\nWWW-Authenticate: Digest realm=\"r\", nonce=\"n2\", algorithm=SHA-256\n",
			"n3", "MD5", ""},
		{"after malformed challenge", "WWW-Authenticate: Digest realm=\"r\", nonce, algorithm=SHA-256\n" +
			"WWW-Authenticate: Digest\trealm=\"r\", nonce=\"n4\", algorithm=sha-512-256, qop=\"auth-int, AUTH\"\n",
			"n4", "SHA-512-256", "auth"},
	} {
		req := invite()
		if err := Authorize(req, challenge("401 Unauthorized", c.headers), "alice", "secret"); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		_, creds := DigestParams(req.Get("Authorization"))
		if creds["nonce"] != c.nonce || creds["algorithm"] != c.algorithm || creds["qop"] != c.qop {
			t.Errorf("%s: got nonce %q, algorithm %q, qop %q", c.name, creds["nonce"], creds["algorithm"], creds["qop"])
		}
	}

	unsupported := challenge("401 Unauthorized", "WWW-Authenticate: Digest realm=\"r\", nonce=\"n\", algorithm=SHA-256-sess\n")
	if err := Authorize(invite(), unsupported, "alice", "secret"); err == nil {
		t.Error("authorize accepted a challenge without supported digest credentials")
	}
}
