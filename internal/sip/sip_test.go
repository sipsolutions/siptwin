package sip

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// msg turns a readable test message into wire format: LF becomes CRLF and
// "Content-Length: N" is filled in with the real body length.
func msg(s string) string {
	s = strings.ReplaceAll(s, "\n", "\r\n")
	_, body, _ := strings.Cut(s, "\r\n\r\n")
	return strings.Replace(s, "Content-Length: N", fmt.Sprintf("Content-Length: %d", len(body)), 1)
}

// RFC 3665 section 3.1, message F1 (basic session establishment).
var rfc3665Invite = msg(`INVITE sip:bob@biloxi.example.com SIP/2.0
Via: SIP/2.0/TCP client.atlanta.example.com:5060;branch=z9hG4bK74bf9
Max-Forwards: 70
From: Alice <sip:alice@atlanta.example.com>;tag=9fxced76sl
To: Bob <sip:bob@biloxi.example.com>
Call-ID: 3848276298220188511@atlanta.example.com
CSeq: 1 INVITE
Contact: <sip:alice@client.atlanta.example.com;transport=tcp>
Content-Type: application/sdp
Content-Length: N

v=0
o=alice 2890844526 2890844526 IN IP4 client.atlanta.example.com
s=-
c=IN IP4 192.0.2.101
t=0 0
m=audio 49172 RTP/AVP 0
a=rtpmap:0 PCMU/8000
`)

// RFC 3665 section 3.2 style 180 through two record-routing proxies.
var ringing = msg(`SIP/2.0 180 Ringing
Via: SIP/2.0/UDP ss2.biloxi.example.com:5060;branch=z9hG4bK721e4.1
Via: SIP/2.0/UDP ss1.atlanta.example.com:5060;branch=z9hG4bK2d4790.1;received=192.0.2.111
Via: SIP/2.0/UDP client.atlanta.example.com:5060;branch=z9hG4bK74bf9;received=192.0.2.101
Record-Route: <sip:ss2.biloxi.example.com;lr>, <sip:ss1.atlanta.example.com;lr;ftag=9fxced76sl>
From: Alice <sip:alice@atlanta.example.com>;tag=9fxced76sl
To: Bob <sip:bob@biloxi.example.com>;tag=314159
Call-ID: 2xTb9vxSit55XU7p8@atlanta.example.com
CSeq: 1 INVITE
Contact: <sip:bob@client.biloxi.example.com>
Content-Length: 0

`)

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
l: N

v=0
o=mhandley 29739 7272939 IN IP4 192.0.2.3
s=-
c=IN IP4 192.0.2.4
t=0 0
m=audio 49217 RTP/AVP 0 12
`) + "\tweird trailing body line\r\n"

func TestRoundTrip(t *testing.T) {
	// "l: N" is filled in after the body is complete.
	tort := strings.Replace(torture, "l: N", fmt.Sprintf("l: %d", len(torture)-strings.Index(torture, "\r\n\r\n")-4), 1)
	for name, text := range map[string]string{"rfc3665 invite": rfc3665Invite, "ringing": ringing, "torture": tort} {
		m, err := Parse([]byte(text))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := m.String(); got != text {
			t.Errorf("%s: round trip differs\n got: %q\nwant: %q", name, got, text)
		}
	}
}

func TestAccessors(t *testing.T) {
	m, err := ParseText([]byte(torture))
	if err != nil {
		t.Fatal(err)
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
	if got := len(m.Values("v")); got != 2 {
		t.Errorf("got %d Via values, want 2", got)
	}
	if got := len(m.Values("From")); got != 2 {
		t.Errorf("got %d From values, want 2 (From is not split on commas)", got)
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

func TestParseErrors(t *testing.T) {
	for _, text := range []string{
		"",
		"INVITE sip:x SIP/7.0\r\n\r\n",
		"SIP/2.0 99 Low\r\n\r\n",
		"INVITE sip:x SIP/2.0\r\nno colon here\r\n\r\n",
	} {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("Parse(%q): want an error", text)
		}
	}
}

func TestEditing(t *testing.T) {
	m, _ := ParseText([]byte("INVITE sip:x SIP/2.0\r\nl: 10\r\nVia: a\r\nX-A: 1\r\nX-A: 2\r\n\r\n"))
	m.Set("Content-Length", "0")
	m.Set("x-a", "3")
	m.Add("X-B", "4")
	m.Remove("VIA")
	want := "INVITE sip:x SIP/2.0\r\nl: 0\r\nX-A: 3\r\nX-B: 4\r\n\r\n"
	if got := m.String(); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestParams(t *testing.T) {
	rr := "<sip:p1.example.com;lr;ftag=abc>;x=1"
	if v, ok := URIParam(rr, "lr"); !ok || v != "" {
		t.Errorf("URIParam lr = %q %v, want present", v, ok)
	}
	if v, _ := URIParam(rr, "ftag"); v != "abc" {
		t.Errorf("URIParam ftag = %q", v)
	}
	if v, _ := HeaderParam(rr, "x"); v != "1" {
		t.Errorf("HeaderParam x = %q", v)
	}
	if _, ok := HeaderParam(rr, "lr"); ok {
		t.Error("lr is a URI parameter, not a header parameter")
	}
	if v, _ := HeaderParam("sip:bob@x;tag=7", "tag"); v != "7" {
		t.Errorf("addr-spec tag = %q", v)
	}
	if got := URIUser("tel:+33123;phone-context=x"); got != "+33123" {
		t.Errorf("tel user = %q", got)
	}
}

func TestWithHeaderParam(t *testing.T) {
	via := "SIP/2.0/UDP first, SIP/2.0/UDP second;branch=old"
	if _, ok := HeaderParam(via, "branch"); ok {
		t.Error("the first Via has no branch")
	}
	if got := WithHeaderParam(via, "branch", "new"); got != "SIP/2.0/UDP first;branch=new, SIP/2.0/UDP second;branch=old" {
		t.Errorf("Via = %q", got)
	}

	for _, tc := range []struct{ header, want string }{
		{`"Bob;tag=old" <sip:bob@x;tag=old>;TAG=old;x=old`, `"Bob;tag=old" <sip:bob@x;tag=old>;TAG=new;x=old`},
		{"sip:bob@x;tagged=old", "sip:bob@x;tagged=old;tag=new"},
		{"sip:bob@x;tag;foo", "sip:bob@x;tag=new;foo"},
	} {
		if got := WithHeaderParam(tc.header, "tag", "new"); got != tc.want {
			t.Errorf("WithHeaderParam(%q) = %q, want %q", tc.header, got, tc.want)
		}
	}
}

func TestSplitValues(t *testing.T) {
	got := splitValues(`"a, <b>" <sip:a@x;p=1,2>, <sip:b@y> , sip:c@z`)
	want := []string{`"a, <b>" <sip:a@x;p=1,2>`, "<sip:b@y>", "sip:c@z"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestRouteSet(t *testing.T) {
	resp, _ := Parse([]byte(ringing))
	want := []string{"<sip:ss1.atlanta.example.com;lr;ftag=9fxced76sl>", "<sip:ss2.biloxi.example.com;lr>"}
	if got := resp.RouteSet(); !slices.Equal(got, want) {
		t.Errorf("UAC route set = %q, want %q", got, want)
	}
	req, _ := ParseText([]byte("BYE sip:x SIP/2.0\r\nRecord-Route: <sip:a;lr>\r\nRecord-Route: <sip:b;lr>\r\n\r\n"))
	if got := req.RouteSet(); !slices.Equal(got, []string{"<sip:a;lr>", "<sip:b;lr>"}) {
		t.Errorf("UAS route set = %q", got)
	}
}

func TestNewResponse(t *testing.T) {
	inv, _ := Parse([]byte(rfc3665Invite))
	inv.Add("Record-Route", "<sip:proxy;lr>")

	trying := NewResponse(inv, 100, "", "t1")
	if trying.ToTag() != "" {
		t.Error("100 Trying must not get a To tag")
	}
	if len(trying.Values("Record-Route")) != 0 {
		t.Error("100 Trying must not copy Record-Route")
	}

	ok := NewResponse(inv, 200, "", "t1")
	if ok.StartLine != "SIP/2.0 200 OK" || ok.ToTag() != "t1" {
		t.Errorf("200: %q with To tag %q", ok.StartLine, ok.ToTag())
	}
	if ok.Get("Record-Route") != "<sip:proxy;lr>" {
		t.Error("200 to INVITE must copy Record-Route")
	}
	for _, name := range []string{"Via", "From", "Call-ID", "CSeq"} {
		if ok.Get(name) != inv.Get(name) {
			t.Errorf("%s not copied", name)
		}
	}
	if ok.Get("Contact") != "" || ok.Get("Content-Type") != "" {
		t.Error("Contact and body headers must not be copied")
	}

	bye, _ := ParseText([]byte("BYE sip:x SIP/2.0\r\nTo: <sip:a@x>;tag=old\r\nRecord-Route: <sip:p;lr>\r\nCSeq: 2 BYE\r\n\r\n"))
	byeOK := NewResponse(bye, 200, "", "new")
	if byeOK.Get("To") != "<sip:a@x>;tag=old" {
		t.Errorf("existing To tag must be kept, got %q", byeOK.Get("To"))
	}
	if byeOK.Get("Record-Route") != "" {
		t.Error("200 to BYE must not copy Record-Route")
	}
	if got := NewResponse(bye, 480, "Gone Fishing", "x").StartLine; got != "SIP/2.0 480 Gone Fishing" {
		t.Errorf("custom reason: %q", got)
	}
}

func TestSummaryAndRequires(t *testing.T) {
	r, _ := Parse([]byte(ringing))
	if got := r.Summary(); got != "180 Ringing (INVITE)" {
		t.Errorf("Summary = %q", got)
	}
	inv, _ := Parse([]byte(rfc3665Invite))
	if got := inv.Summary(); got != "INVITE sip:bob@biloxi.example.com" {
		t.Errorf("Summary = %q", got)
	}
	if !inv.HasSDP() || r.HasSDP() {
		t.Errorf("HasSDP: INVITE %v, 180 %v", inv.HasSDP(), r.HasSDP())
	}
	inv.Add("Require", "timer, 100rel")
	if !inv.Requires("100REL") || inv.Requires("path") {
		t.Error("Requires")
	}
}

func TestDupFilter(t *testing.T) {
	f := NewDupFilter()
	if f.Seen("a", []byte("x")) || !f.Seen("a", []byte("x")) || f.Seen("b", []byte("x")) {
		t.Error("DupFilter must report the second identical datagram from the same source only")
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

func TestNewCancel(t *testing.T) {
	inv, _ := Parse([]byte(routedInvite))
	got := NewCancel(inv).String()
	want := "CANCEL sip:bob@biloxi.example.com SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP client.atlanta.example.com:5060;branch=z9hG4bK74bf9;rport\r\n" +
		"Max-Forwards: 70\r\n" +
		"Route: <sip:ss1.atlanta.example.com;lr>\r\n" +
		"From: Alice <sip:alice@atlanta.example.com>;tag=9fxced76sl\r\n" +
		"To: Bob <sip:bob@biloxi.example.com>\r\n" +
		"Call-ID: 3848276298220188511@atlanta.example.com\r\n" +
		"CSeq: 7 CANCEL\r\n\r\n"
	if got != want {
		t.Errorf("CANCEL:\n%s\nwant:\n%s", got, want)
	}
}

func TestNewAck(t *testing.T) {
	inv, _ := Parse([]byte(routedInvite))

	// A 487 is acknowledged in its transaction: same Request-URI, Via and
	// Route as the INVITE, the To of the response.
	busy := NewResponse(inv, 487, "", "314159")
	got := NewAck(inv, busy, "z9hG4bKnew").String()
	want := "ACK sip:bob@biloxi.example.com SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP client.atlanta.example.com:5060;branch=z9hG4bK74bf9;rport\r\n" +
		"Max-Forwards: 70\r\n" +
		"Route: <sip:ss1.atlanta.example.com;lr>\r\n" +
		"From: Alice <sip:alice@atlanta.example.com>;tag=9fxced76sl\r\n" +
		"To: Bob <sip:bob@biloxi.example.com>;tag=314159\r\n" +
		"Call-ID: 3848276298220188511@atlanta.example.com\r\n" +
		"CSeq: 7 ACK\r\n\r\n"
	if got != want {
		t.Errorf("ACK of 487:\n%s\nwant:\n%s", got, want)
	}

	// A 200 is acknowledged in the dialog: to its Contact, through its route
	// set reversed, with a new branch and the INVITE's credentials.
	ok := NewResponse(inv, 200, "", "314159")
	ok.Add("Record-Route", "<sip:ss2.biloxi.example.com;lr>, <sip:ss1.atlanta.example.com;lr>")
	ok.Add("Contact", "<sip:bob@client.biloxi.example.com>")
	got = NewAck(inv, ok, "z9hG4bKnew").String()
	want = "ACK sip:bob@client.biloxi.example.com SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP client.atlanta.example.com:5060;branch=z9hG4bKnew;rport\r\n" +
		"Max-Forwards: 70\r\n" +
		"Route: <sip:ss1.atlanta.example.com;lr>\r\n" +
		"Route: <sip:ss2.biloxi.example.com;lr>\r\n" +
		"From: Alice <sip:alice@atlanta.example.com>;tag=9fxced76sl\r\n" +
		"To: Bob <sip:bob@biloxi.example.com>;tag=314159\r\n" +
		"Call-ID: 3848276298220188511@atlanta.example.com\r\n" +
		"CSeq: 7 ACK\r\n" +
		`Proxy-Authorization: Digest username="alice", realm="atlanta.example.com"` + "\r\n\r\n"
	if got != want {
		t.Errorf("ACK of 200:\n%s\nwant:\n%s", got, want)
	}
}

func TestAckBranch(t *testing.T) {
	inv, _ := Parse([]byte(routedInvite))
	inv.Set("Via", `SIP/2.0/UDP host;note="x;branch=other";Branch = old ;rport`)
	ack := NewAck(inv, NewResponse(inv, 200, "", "bob"), "new")
	want := `SIP/2.0/UDP host;note="x;branch=other";Branch = new ;rport`
	if got := ack.Get("Via"); got != want {
		t.Errorf("Via = %q, want %q", got, want)
	}
	if got := ack.Branch(); got != "new" {
		t.Errorf("branch = %q, want new", got)
	}
}

func TestNewBye(t *testing.T) {
	inv, _ := Parse([]byte(routedInvite))
	inv.Add("Record-Route", "<sip:ss1.atlanta.example.com;lr>, <sip:ss2.biloxi.example.com;lr>")
	ok := NewResponse(inv, 200, "", "314159")
	ok.Add("Contact", "<sip:bob@client.biloxi.example.com>")

	// The UAC: to the 200's Contact, through its route set reversed.
	got := NewBye(inv, ok, true, "SIP/2.0/UDP client.atlanta.example.com:5060;branch=z9hG4bKa", 8).String()
	want := "BYE sip:bob@client.biloxi.example.com SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP client.atlanta.example.com:5060;branch=z9hG4bKa\r\n" +
		"Max-Forwards: 70\r\n" +
		"Route: <sip:ss2.biloxi.example.com;lr>\r\n" +
		"Route: <sip:ss1.atlanta.example.com;lr>\r\n" +
		"From: Alice <sip:alice@atlanta.example.com>;tag=9fxced76sl\r\n" +
		"To: Bob <sip:bob@biloxi.example.com>;tag=314159\r\n" +
		"Call-ID: 3848276298220188511@atlanta.example.com\r\n" +
		"CSeq: 8 BYE\r\n\r\n"
	if got != want {
		t.Errorf("BYE of the UAC:\n%s\nwant:\n%s", got, want)
	}

	// The UAS: to the INVITE's Contact, through its route set in order,
	// with From and To swapped.
	got = NewBye(inv, ok, false, "SIP/2.0/UDP client.biloxi.example.com:5060;branch=z9hG4bKb", 1).String()
	want = "BYE sip:alice@client.atlanta.example.com SIP/2.0\r\n" +
		"Via: SIP/2.0/UDP client.biloxi.example.com:5060;branch=z9hG4bKb\r\n" +
		"Max-Forwards: 70\r\n" +
		"Route: <sip:ss1.atlanta.example.com;lr>\r\n" +
		"Route: <sip:ss2.biloxi.example.com;lr>\r\n" +
		"From: Bob <sip:bob@biloxi.example.com>;tag=314159\r\n" +
		"To: Alice <sip:alice@atlanta.example.com>;tag=9fxced76sl\r\n" +
		"Call-ID: 3848276298220188511@atlanta.example.com\r\n" +
		"CSeq: 1 BYE\r\n\r\n"
	if got != want {
		t.Errorf("BYE of the UAS:\n%s\nwant:\n%s", got, want)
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
		m, _ := Parse([]byte(rfc3665Invite))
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

	for _, c := range []struct {
		challenge *Message
		want      string
	}{
		{challenge("200 OK", ""), "authorize: 200 OK (INVITE) is not a 401 or 407 challenge"},
		{challenge("401 Unauthorized", ""), "authorize: 401 Unauthorized (INVITE) has no WWW-Authenticate header"},
		{challenge("401 Unauthorized", "WWW-Authenticate: Basic realm=\"r\"\n"), "authorize: no Digest challenge"},
		{challenge("401 Unauthorized", "WWW-Authenticate: Digest realm=\"r\", nonce=\"n\", algorithm=SHA-256\n"),
			"authorize: no Digest challenge with algorithm MD5 and qop auth or none in WWW-Authenticate: Digest realm=\"r\", nonce=\"n\", algorithm=SHA-256"},
		{challenge("407 Proxy Authentication Required", "Proxy-Authenticate: Digest realm=\"r\", nonce=\"n\", qop=\"auth-int\"\n"), "authorize: no Digest challenge"},
	} {
		if err := Authorize(invite(), c.challenge, "alice", "secret"); err == nil || !strings.HasPrefix(err.Error(), c.want) {
			t.Errorf("got %v, want %q", err, c.want)
		}
	}
}
