package runner

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sipsolutions/siptwin/internal/capture"
)

// runLua runs a script and returns its result and log.
func runLua(t *testing.T, code string) (Result, string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "test.lua")
	if err := os.WriteFile(file, []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	res := New(Options{Log: &log}).Run(t.Context(), file)
	return res, log.String()
}

func wantStatus(t *testing.T, res Result, log string, want Status) {
	t.Helper()
	if res.Status != want {
		t.Fatalf("status %s, want %s\nfailures: %v\nerror: %s\nlog:\n%s", res.Status, want, res.Failures, res.Err, log)
	}
}

// setup is the start of most test scripts: alice sends to bob.
const setup = `
local bob   = ua { name = "bob",   bind = "127.0.0.1:0" }
local alice = ua { name = "alice", bind = "127.0.0.1:0",
                   remote = bob.local_ip .. ":" .. bob.local_port }
`

// TestExamples runs every scenario in examples/: each must pass, and some
// must log these lines.
func TestExamples(t *testing.T) {
	wantLog := map[string][]string{
		"call": {"alice -> ", "INVITE sip:bob@127.0.0.1", "180 Ringing (INVITE) (skipped)",
			"+ SDP (PCMU,PCMA)\n", "200 OK (INVITE) + SDP (PCMA)\n"},
		"register": {"(answered 200 automatically)"},
	}
	files, _ := filepath.Glob("../../examples/*.lua")
	if len(files) == 0 {
		t.Fatal("no examples/*.lua")
	}
	for _, file := range files {
		name := strings.TrimSuffix(filepath.Base(file), ".lua")
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var log bytes.Buffer
			res := New(Options{Log: &log}).Run(t.Context(), file)
			wantStatus(t, res, log.String(), Pass)
			for _, want := range append(wantLog[name], "PASS  "+name) {
				if !strings.Contains(log.String(), want) {
					t.Errorf("log has no %q:\n%s", want, log.String())
				}
			}
		})
	}
}

// TestBranchExample runs examples/branch.lua with the answers that
// TestExamples leaves out.
func TestBranchExample(t *testing.T) {
	for answer, want := range map[string]string{
		"early": "183 Session Progress (INVITE)",
		"busy":  "bob is busy",
	} {
		t.Run(answer, func(t *testing.T) {
			t.Parallel()
			var log bytes.Buffer
			res := New(Options{Vars: map[string]string{"answer": answer}, Log: &log}).Run(t.Context(), "../../examples/branch.lua")
			wantStatus(t, res, log.String(), Pass)
			if !strings.Contains(log.String(), want) {
				t.Errorf("log has no %q:\n%s", want, log.String())
			}
		})
	}
}

func TestTemplateFormatting(t *testing.T) {
	res, log := runLua(t, setup+`
empty = ""
alice:send [[
MESSAGE sip:bob@{{remote_ip}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
X-Same-Branch: {{branch}}
{{empty}}
Call-ID: {{call_id}}
CSeq: 1 MESSAGE
Content-Type: text/plain

hello
world
]]
local text = bob:expect("MESSAGE")
check(text:header("X-Same-Branch") == text:branch(), "one render uses one branch")
check(text.body == "hello\nworld\n", "text bodies keep their line endings")
check(text:header("Content-Length") == "12", "Content-Length counts the body")

alice:send [[
MESSAGE sip:bob@x SIP/2.0
Call-ID: {{call_id}}
CSeq: 2 MESSAGE
Content-Type: application/sdp

v=0
m=audio 1 RTP/AVP 0
]]
check(bob:expect("MESSAGE").body == "v=0\r\nm=audio 1 RTP/AVP 0\r\n", "SDP bodies get CRLF")
`)
	wantStatus(t, res, log, Pass)
}

func TestNameLookup(t *testing.T) {
	res, log := runLua(t, setup+`
x = "global"
local_ip = "global"
local tpl = [[
MESSAGE sip:bob@x SIP/2.0
X-Value: {{x}}
X-IP: {{local_ip}}
]]
local rendered = alice:render(tpl)
check(rendered:header("X-Value") == "global", "global names are visible")
check(rendered:header("X-IP") == alice.local_ip, "UA values take precedence over globals")
check(alice:render(tpl, { x = "argument" }):header("X-Value") == "argument", "explicit variables take precedence")
`)
	wantStatus(t, res, log, Pass)

	res, log = runLua(t, setup+`
local hidden = "local"
alice:send [[
MESSAGE sip:bob@x SIP/2.0
X-Value: {{hidden}}
]]
`)
	wantStatus(t, res, log, Error)
	if !strings.Contains(res.Err, "template {{hidden}}: 'hidden' is nil") {
		t.Errorf("error %q must name the template and the local", res.Err)
	}
}

func TestReply(t *testing.T) {
	res, log := runLua(t, setup+`
alice:send [[
INVITE sip:bob@x SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
Record-Route: <sip:proxy;lr>
From: <sip:alice@x>;tag={{tag}}
To: <sip:bob@x>
Call-ID: {{call_id}}
CSeq: 1 INVITE
Supported: timer
]]
local inv = bob:expect("INVITE")
bob:reply(inv, 100)
bob:reply(inv, 180, { reason = "Ringing Loudly", headers = "X-B: 2\nX-A: 1\nX-A: 3",
                      body = "", content_type = "text/plain" })
bob:reply(inv, 200, { headers = { ["X-Echo"] = inv.from_user }, remove = { "Record-Route" },
                      sdp = "v=0\nc=IN IP4 {{local_ip}}\nm=audio {{rtp_port}} RTP/AVP 0" })

local trying = alice:expect(100)
check(trying.to_tag == nil, "no To tag on 100")
check(trying:header("Contact") == nil and trying:header("Record-Route") == nil, "100 has no Contact or Record-Route")

local ringing = alice:expect(180)
check(ringing.reason == "Ringing Loudly", "reason")
check(ringing:header("Content-Type") == "text/plain", "explicit empty body")
check(ringing.to_tag == bob.tag, "To tag")
check(ringing:contact_uri() == "sip:" .. bob.local_ip .. ":" .. bob.local_port, "Contact is added")
check(ringing:header("Record-Route") == "<sip:proxy;lr>", "Record-Route is copied")
local names = {}
for line in string.gmatch(tostring(ringing), "X%-%a: %d") do names[#names + 1] = line end
check(table.concat(names, ",") == "X-B: 2,X-A: 1,X-A: 3", "header string order: " .. table.concat(names, ","))

local ok = alice:expect { 200, method = "INVITE" }
check(ok:header("X-Echo") == "alice", "value copied from the request")
check(ok:header("Record-Route") == nil, "remove")
check(ok.sdp ~= nil and ok.sdp.media[1].port == bob.rtp_port, "SDP template")
check(ok:header("Content-Type") == "application/sdp", "Content-Type")
`)
	wantStatus(t, res, log, Pass)
}

// TestMessageTime checks m.time: when a message was sent or received, so
// a script can check a minimum delay.
func TestMessageTime(t *testing.T) {
	res, log := runLua(t, setup+`
local sent = alice:send [[
MESSAGE sip:bob@{{remote_ip}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
From: <sip:alice@{{local_ip}}>;tag={{tag}}
To: <sip:bob@{{remote_ip}}>
Call-ID: {{call_id}}
CSeq: 1 MESSAGE
]]
local m = bob:expect("MESSAGE")
sleep(100)
local ok = bob:reply(m, 200)
local r = alice:expect { 200, method = "MESSAGE" }
check(sent.time <= m.time and ok.time <= r.time, "a message is received after it is sent")
check(r.time - sent.time >= 100, "the 200 came " .. (r.time - sent.time) .. " ms after the MESSAGE")
check(alice:render("BYE sip:bob@x SIP/2.0\n").time == nil, "a message not sent has no time")
`)
	wantStatus(t, res, log, Pass)
}

func TestMessageAPI(t *testing.T) {
	res, log := runLua(t, setup+`
local m = alice:render [[
MESSAGE sip:bob@x SIP/2.0
Contact: <sip:a@x>, <sip:b@x>
Contact: <sip:c@x>
Record-Route: <sip:p1;lr>
Call-ID: 1
CSeq: 1 MESSAGE
]]
local contacts = m:headers("Contact")
check(#contacts == 3 and contacts[2] == "<sip:b@x>", "headers: " .. table.concat(contacts, " | "))
check(m:copy("Contact") == "Contact: <sip:a@x>, <sip:b@x>\r\nContact: <sip:c@x>", "copy: " .. m:copy("Contact"))
check(m:copy("X-None") == "", "copy of an absent header")
check(m:uri_param("Record-Route", "lr") == "", "uri_param of a flag")
check(m:uri_param("Record-Route", "x") == nil, "uri_param of an absent parameter")

local s = sdp.parse("v=0\r\nm=audio 4000 RTP/AVP 0 101\r\na=rtpmap:101 telephone-event/8000\r\na=ptime:20\r\n")
local md = s.media[1]
md:set("c", "IN IP4 192.0.2.1")
md:set("c", "IN IP4 192.0.2.9")
md:add("a=x-test:1")
md:remove_attr("rtpmap")
m.sdp = s
local copy = m.sdp
copy.media[1]:set("c", "IN IP4 192.0.2.10")
check(tostring(m.sdp) == "v=0\r\nm=audio 4000 RTP/AVP 0 101\r\na=ptime:20\r\nc=IN IP4 192.0.2.9\r\na=x-test:1\r\n", "media edits:\n" .. tostring(s))
`)
	wantStatus(t, res, log, Pass)
}

func TestFailures(t *testing.T) {
	res, log := runLua(t, `
check(false, "first")
check(1 == 1, "fine")
check(false, "second")
log("still running")
`)
	wantStatus(t, res, log, Fail)
	if len(res.Failures) != 2 || res.Failures[1].Where != res.File+":4" || res.Failures[1].Msg != "second" {
		t.Errorf("failures %+v", res.Failures)
	}
	if !strings.Contains(log, "still running") {
		t.Error("check must not stop the file")
	}

	res, log = runLua(t, `fail("boom") log("not reached")`)
	wantStatus(t, res, log, Fail)
	if strings.Contains(log, "not reached") {
		t.Error("fail must stop the file")
	}

}

func TestCheckHelpers(t *testing.T) {
	res, log := runLua(t, setup+`
m = alice:render [[
INVITE sip:bob@x SIP/2.0
Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK1
i: abc
Reason: Q.850;cause=17
Contact: <sip:a@192.0.2.1>, <sip:b@192.0.2.1>
Content-Type: application/sdp

v=0
a=sendonly
]]
check_header(m, "Call-ID", "abc")
check_header(m, "Contact", "sip:b@")
check_header_match(m, "Reason", "cause=1[67]")
check_no_header(m, "X-Internal")
check_body(m, "a=sendonly")
check_no_body(m, "a=recvonly")

check_header(m, "Reason", "cause=16")
check_header_match(m, "Contact", "^<sip:c@")
check_no_header(m, "i")
check_body(m, "a=send")
check_no_body(m, "a=sendonly")
`)
	wantStatus(t, res, log, Fail)
	want := []string{
		`Reason "Q.850;cause=17" does not contain "cause=16"`,
		`Contact "<sip:a@192.0.2.1>", "<sip:b@192.0.2.1>" does not match "^<sip:c@"`,
		`unexpected i header "abc"`,
		`no body line "a=send"`,
		`unexpected body line "a=sendonly"`,
	}
	if len(res.Failures) != len(want) {
		t.Fatalf("failures: %+v", res.Failures)
	}
	for i, detail := range want {
		if got := res.Failures[i].Msg; !strings.Contains(got, detail) {
			t.Errorf("failure %d = %q, want %q", i+1, got, detail)
		}
	}
}

// TestExpectNone fails on a message that comes during the wait, here
// alice's repeat after T1 of a MESSAGE that bob took without answering,
// and on one queued before it, as during another UA's wait.
func TestExpectNone(t *testing.T) {
	const send = `
local bob   = ua { name = "bob",   bind = "127.0.0.1:0", auto_retransmit = false }
local alice = ua { name = "alice", bind = "127.0.0.1:0", t1 = 100,
                   remote = bob.local_ip .. ":" .. bob.local_port }
bob:expect_none(50)
alice:send [[
MESSAGE sip:bob@x SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
Call-ID: {{call_id}}
CSeq: 1 MESSAGE
]]
`
	for _, c := range []struct{ name, wait, want, end string }{
		{"during the wait", "bob:expect(\"MESSAGE\")\nbob:expect_none(1000)", "expect_none: unexpected MESSAGE sip:bob@x within 1000 ms", ""},
		{"before the wait", "sleep(100)\nbob:expect_none(0)", "expect_none: unexpected MESSAGE sip:bob@x, already received ", " ms earlier"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, log := runLua(t, send+c.wait+"\nlog(\"not reached\")\n")
			wantStatus(t, res, log, Fail)
			if len(res.Failures) != 1 || !strings.Contains(res.Failures[0].Msg, c.want) || !strings.HasSuffix(res.Failures[0].Msg, c.end) {
				t.Errorf("failures %+v, want %q ... %q", res.Failures, c.want, c.end)
			}
			if strings.Contains(log, "not reached") {
				t.Error("expect_none must stop the file")
			}
		})
	}
}

// TestInvalidOptions checks that invalid Lua options raise ERROR and name the problem.
func TestInvalidOptions(t *testing.T) {
	const prelude = setup + `
local tpl = "MESSAGE sip:bob@x SIP/2.0\n"
local req = alice:render(tpl)
local target = sdp.parse("c=IN IP4 127.0.0.1\nm=audio " .. bob.rtp_port .. " RTP/AVP 0 8\n")
`
	for _, c := range []struct{ name, script, want string }{
		{"remote", `ua { name = "carol", remote = false }`, "remote must be a string"},
		{"transport", `ua { name = "carol", transport = "TCP" }`, `transport must be "udp", "tcp" or "tls", got "TCP"`},
		{"tls without its transport", `ua { name = "carol", transport = "tcp", tls = {} }`, `tls requires transport = "tls"`},
		{"tls option", `ua { name = "carol", transport = "tls", tls = { servername = "x" } }`, `tls: unknown option "servername"`},
		{"tls verify", `ua { name = "carol", transport = "tls", tls = { verify = "false" } }`, `verify must be true or false, got "false"`},
		{"auto_options", `ua { name = "carol", auto_options = "false" }`, `auto_options must be true or false, got "false"`},
		{"auto_retransmit", `ua { name = "carol", auto_retransmit = "false" }`, `auto_retransmit must be true or false, got "false"`},
		{"t1 type", `ua { name = "carol", t1 = "fast" }`, `t1 must be a number, got "fast"`},
		{"t1 zero", `ua { name = "carol", t1 = 0 }`, "t1 must be above 0, got 0"},
		{"t2 below t1", `ua { name = "carol", t1 = 5000 }`, "t2 (4000) must be at least t1 (5000)"},
		{"method", `bob:expect { 200, method = false, timeout = 0 }`, "method must be a string"},
		{"skip", `bob:expect { 200, skip = 180, timeout = 0 }`, "skip must be a table"},
		{"skip entry", `bob:expect { 200, skip = {false}, timeout = 0 }`, "skip entries must be methods or statuses"},
		{"send raw", `alice:send(tpl, nil, {raw = "false"})`, `raw must be true or false, got "false"`},
		{"message variables", `alice:send(req, {to = "127.0.0.1"})`, "use send(m, nil, opts)"},
		{"to", `alice:send(req, nil, {to = false})`, "to must be a string"},
		{"reason", `alice:reply(req, 200, {reason = false})`, "reason must be a string"},
		{"headers", `alice:reply(req, 200, {headers = false})`, "headers must be a string or table"},
		{"header name", `alice:reply(req, 200, {headers = {"X-Test: 1"}})`, "headers must have string keys"},
		{"remove", `alice:reply(req, 200, {remove = "Contact"})`, "remove must be a table"},
		{"remove entry", `alice:reply(req, 200, {remove = {false}})`, "remove entries must be header names"},
		{"sdp", `alice:reply(req, 200, {sdp = false})`, "sdp must be a string or an SDP object"},
		{"two bodies", `alice:reply(req, 200, {sdp = target, body = "ok"})`, "use either sdp or body"},
		{"missing body", `alice:reply(req, 200, {content_type = "text/plain"})`, "content_type requires body"},
		{"body", `alice:reply(req, 200, {body = false})`, "body must be a string"},
		{"content_type", `alice:reply(req, 200, {body = "ok", content_type = false})`, "content_type must be a string"},
		{"domain", `alice:register { user = "a", domain = false, timeout = 0 }`, "domain must be a string"},
		{"password", `alice:register { user = "a", password = false, timeout = 0 }`, "password must be a string"},
		{"expires", `alice:register { user = "a", expires = 0.5, timeout = 0 }`, "expires must be a whole number, got 0.5"},
		{"ip", `sdp.answer(target, {ip = false, port = 4000})`, "ip must be a string"},
		{"codec", `alice.rtp:start { remote_sdp = target, codec = false }`, "codec must be a string or number"},
		{"local_sdp", `alice.rtp:start { remote_sdp = target, local_sdp = false }`, "local_sdp must be an SDP object"},
		{"send", `alice.rtp:start { remote_sdp = target, send = false }`, "send must be a string"},
		{"send value", `alice.rtp:start { remote_sdp = target, send = "loud" }`, `send must be "silence", "tone", "echo", a .wav or a .pcap file`},
		{"send file", `alice.rtp:start { remote_sdp = target, send = "missing.wav" }`, "missing.wav: no such file"},
		{"rtcp", `alice.rtp:start { remote_sdp = target, rtcp = "yes" }`, `rtcp must be true or false, got "yes"`},
		{"rtcp_interval alone", `alice.rtp:start { remote_sdp = target, rtcp_interval = 100 }`, "rtcp_interval requires rtcp"},
		{"rtcp_interval", `alice.rtp:start { remote_sdp = target, rtcp = true, rtcp_interval = 10 }`, "rtcp_interval must be at least 20, got 10"},
		{"rtcp echo", `alice.rtp:start { remote_sdp = target, rtcp = true, send = "echo" }`, `use either rtcp or send = "echo"`},
		{"rtcp stats", `local x = alice.rtp:stats().rtcp.recieved`, `rtp:stats().rtcp has no field "recieved"`},
		{"unknown ua option", `ua { name = "carol", auto_anwer = true }`, `ua: unknown option "auto_anwer"`},
		{"unknown expect option", `bob:expect { 200, "BYE", methdo = "INVITE", timeout = 0 }`, `expect: unknown option "methdo"`},
		{"unknown reply option", `alice:reply(req, 200, {header = "X-Test: 1"})`, `reply: unknown option "header"`},
		{"challenge ACK", `alice:challenge(alice:render("ACK sip:bob@x SIP/2.0\n"))`, "challenge: ACK and CANCEL are never challenged"},
		{"challenge code", `alice:challenge(req, {code = 403})`, "challenge: 403 Forbidden"},
		{"challenge algorithm", `alice:challenge(req, {algorithm = "SHA-256-sess"})`, `challenge: algorithm "SHA-256-SESS" is not MD5, SHA-256 or SHA-512-256`},
		{"challenge realm", `alice:challenge(req, {realm = 'a"b'})`, `challenge: realm "a\"b" has a quote, a backslash or a line break`},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, log := runLua(t, prelude+c.script)
			wantStatus(t, res, log, Error)
			if !strings.Contains(res.Err, c.want) {
				t.Errorf("error %q, want %q", res.Err, c.want)
			}
		})
	}
}

func TestUnknownFields(t *testing.T) {
	const prelude = setup + `
local req = alice:render("MESSAGE sip:bob@x SIP/2.0\n")
local target = sdp.parse("c=IN IP4 127.0.0.1\nm=audio 4000 RTP/AVP 0 8\n")
`
	res, log := runLua(t, prelude+`
check(req.status == nil and req.src == nil and req.time == nil and req.sdp == nil, "request fields")
check(bob.remote_ip == nil and bob.remote_port == nil, "UA without a remote")
check(alice.rtp:stats().src == nil, "stats before any packet")
`)
	wantStatus(t, res, log, Pass)

	for _, c := range []struct{ name, script, want string }{
		{"message", `local x = req.reasn`, `message has no field "reasn"`},
		{"ua", `local x = alice.locl_ip`, `ua has no field "locl_ip"`},
		{"sdp", `local x = target.medias`, `sdp has no field "medias"`},
		{"media", `local x = target.media[1].prot`, `media section has no field "prot"`},
		{"rtp", `local x = alice.rtp.src`, `rtp has no field "src"`},
		{"stats", `local x = alice.rtp:stats().recieved`, `rtp:stats() has no field "recieved"`},
		{"payload type name", `local x = alice.rtp:stats().payload_types.pcma`, `payload_types is indexed by a payload type from 0 to 127, got "pcma"`},
		{"payload type range", `local x = alice.rtp:stats().payload_types[128]`, `payload_types is indexed by a payload type from 0 to 127, got "128"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, log := runLua(t, prelude+c.script)
			wantStatus(t, res, log, Error)
			if !strings.Contains(res.Err, c.want) {
				t.Errorf("error %q, want %q", res.Err, c.want)
			}
		})
	}
}

// TestExtraArguments checks that an argument a function does not take
// raises ERROR rather than being dropped, and that a trailing nil is
// allowed.
func TestExtraArguments(t *testing.T) {
	res, log := runLua(t, setup+`
local req = alice:render("MESSAGE sip:bob@x SIP/2.0\n", nil, nil)
check(req.method == "MESSAGE", "render", nil)
`)
	wantStatus(t, res, log, Pass)

	for _, c := range []struct{ name, script, want string }{
		{"render", `alice:render("MESSAGE sip:bob@x SIP/2.0", nil, {raw = true})`, "unexpected argument"},
		{"method", `bob:expect("MESSAGE", { timeout = 10 })`, "bad argument #3 to expect (unexpected argument)"},
		{"function", `check(true, "ok", "extra")`, "bad argument #3 to check (unexpected argument)"},
		{"module function", `sdp.parse("v=0", nil, "extra")`, "bad argument #3 to parse (unexpected argument)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, log := runLua(t, setup+c.script+"\nlog(\"not reached\")")
			wantStatus(t, res, log, Error)
			if !strings.Contains(res.Err, c.want) {
				t.Errorf("error %q, want %q", res.Err, c.want)
			}
			if strings.Contains(log, "not reached") {
				t.Error("an extra argument must stop the file")
			}
		})
	}
}

// TestChallenge checks a:challenge and check_auth: bob asks alice to
// authenticate her INVITE, with a 407 by default, and checks the
// credentials she answers with against the password bob expects.
func TestChallenge(t *testing.T) {
	const script = setup + `
local invite = [[
INVITE sip:bob@{{remote_ip}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
From: <sip:alice@{{local_ip}}>;tag={{tag}}
To: <sip:bob@{{remote_ip}}>
Call-ID: {{call_id}}
CSeq: {{cseq}} INVITE
Contact: <sip:alice@{{local_ip}}:{{local_port}}>
]]
local inv = alice:send(invite, { cseq = 1 })
local challenge = bob:challenge(bob:expect("INVITE"), { algorithm = "SHA-256" })
check(challenge.status == 407, "challenge sent " .. challenge.status)
check_header(challenge, "Proxy-Authenticate", 'realm="127.0.0.1", ')
local got = alice:expect { 407, method = "INVITE" }
alice:ack(inv, got)
bob:expect("ACK")
local again = alice:render(invite, { cseq = 2 })
again:authorize(got, "alice", "secret")
again = alice:send(again)
local second = bob:expect("INVITE")
check_auth(second, challenge, "alice", %q)
bob:reply(second, 486)
alice:ack(again, alice:expect { 486, method = "INVITE" })
bob:expect("ACK")
`
	res, log := runLua(t, fmt.Sprintf(script, "secret"))
	wantStatus(t, res, log, Pass)

	res, log = runLua(t, fmt.Sprintf(script, "other"))
	wantStatus(t, res, log, Fail)
	if len(res.Failures) != 1 || !strings.HasSuffix(res.Failures[0].Msg, "Proxy-Authorization: the response does not match the password of alice") {
		t.Errorf("failures %v, want a wrong password\n%s", res.Failures, log)
	}
}

const outgoingCall = setup + `
local inv = alice:send [[
INVITE sip:bob@{{remote_ip}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
From: <sip:alice@{{local_ip}}>;tag={{tag}}
To: <sip:bob@{{remote_ip}}>
Call-ID: {{call_id}}
CSeq: 1 INVITE
Contact: <sip:alice@{{local_ip}}:{{local_port}}>
]]
`

const answeredCall = outgoingCall + `
bob:reply(bob:expect("INVITE"), 200)
local ok = alice:expect(200)
`

// TestHangup checks what the UAs send when a file fails or passes.
// overTCP makes the UAs of a script use TCP.
var overTCP = strings.NewReplacer(`bind = `, `transport = "tcp", bind = `, "SIP/2.0/UDP", "SIP/2.0/TCP")

// TestTransport checks the Via and Contact that siptwin builds, and that a
// refused connection fails the test.
func TestTransport(t *testing.T) {
	for _, c := range []struct{ option, via, params string }{
		{"", "SIP/2.0/UDP", ""},
		{`transport = "udp",`, "SIP/2.0/UDP", ""},
		{`transport = "tcp",`, "SIP/2.0/TCP", ";transport=tcp"},
		{`transport = "tls", tls = { verify = false },`, "SIP/2.0/TLS", ";transport=tls"},
	} {
		res, log := runLua(t, strings.ReplaceAll(answeredCall, "bind = ", c.option+"bind = ")+`
local contact = "<sip:" .. bob.local_ip .. ":" .. bob.local_port .. "`+c.params+`>"
check(ok:header("Contact") == contact, "Contact " .. ok:header("Contact"))
alice:bye(ok)
local bye = bob:expect("BYE")
check(bye:header("Via"):find("`+c.via+` " .. alice.local_ip .. ":" .. alice.local_port .. ";", 1, true), "Via " .. bye:header("Via"))
bob:reply(bye, 200)
alice:expect(200)
`)
		wantStatus(t, res, log, Pass)
	}

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	remote := ln.Addr().String()
	ln.Close()
	res, log := runLua(t, `
local alice = ua { name = "alice", transport = "tcp", remote = "`+remote+`" }
alice:send("OPTIONS sip:bob@x SIP/2.0")
`)
	wantStatus(t, res, log, Fail)
	if want := "UA alice: send to " + remote; !strings.Contains(res.Failures[0].Msg, want) || !strings.Contains(res.Failures[0].Msg, "refused") {
		t.Errorf("failure %q, want %q refused", res.Failures[0].Msg, want)
	}
}

// writeCert writes a certificate for name, its own CA, to sbc.pem in dir,
// and its key to sbc.key.
func writeCert(t *testing.T, dir, name string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{DNSNames: []string{name}, NotAfter: time.Now().Add(time.Hour)}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	for file, block := range map[string]*pem.Block{
		"sbc.pem": {Type: "CERTIFICATE", Bytes: cert},
		"sbc.key": {Type: "PRIVATE KEY", Bytes: pkcs8},
	} {
		if err := os.WriteFile(filepath.Join(dir, file), pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestTLS has alice call an SBC, bob, whose certificate is for
// sbc.example.net.
func TestTLS(t *testing.T) {
	dir := t.TempDir()
	writeCert(t, dir, "sbc.example.net")
	for _, c := range []struct {
		name, tls string // alice's tls options
		want      Status
		msg       string
	}{
		{"trusted", `ca = "sbc.pem", server_name = "sbc.example.net"`, Pass, ""},
		{"not verified", `verify = false`, Pass, ""},
		{"unknown CA", `server_name = "sbc.example.net"`, Fail, "TLS handshake: tls: failed to verify certificate"},
		{"other name", `ca = "sbc.pem", server_name = "other.example.net"`, Fail, "valid for sbc.example.net, not other.example.net"},
		{"no name", `ca = "sbc.pem"`, Fail, "cannot validate certificate for 127.0.0.1"},
		{"missing CA", `ca = "missing.pem"`, Error, "missing.pem: no such file"},
		{"CA without a certificate", `ca = "sbc.key"`, Error, "tls: ca: no certificate in sbc.key"},
		{"certificate without a key", `cert = "sbc.pem"`, Error, "tls: cert and key go together"},
		{"key that is a certificate", `cert = "sbc.pem", key = "sbc.pem"`, Error, "tls: cert and key: "},
	} {
		t.Run(c.name, func(t *testing.T) {
			script := strings.NewReplacer(
				`name = "bob",`, `name = "bob", transport = "tls", tls = { cert = "sbc.pem", key = "sbc.key" },`,
				`name = "alice",`, `name = "alice", transport = "tls", tls = { `+c.tls+` },`,
			).Replace(answeredCall)
			file := filepath.Join(dir, "test.lua")
			if err := os.WriteFile(file, []byte(script), 0o600); err != nil {
				t.Fatal(err)
			}
			var log bytes.Buffer
			res := New(Options{Log: &log}).Run(t.Context(), file)
			wantStatus(t, res, log.String(), c.want)
			got := res.Err
			if c.want == Fail {
				got = res.Failures[0].Msg
			}
			if !strings.Contains(got, c.msg) {
				t.Errorf("message %q, want %q", got, c.msg)
			}
		})
	}
}

func TestHangup(t *testing.T) {
	for _, c := range []struct {
		name, code string
		want       Status
		cleanup    string
	}{
		{"INVITE never taken", outgoingCall + `alice:expect { 100, timeout = 20 }`, Fail, "487 Request Terminated (INVITE)"},
		{"failed check", answeredCall + `check(false, "failed")`, Fail, "BYE sip:"},
		{"script error", answeredCall + `error("broken script")`, Error, "BYE sip:"},
		{"passed", answeredCall, Pass, ""},
		{"over TCP", overTCP.Replace(answeredCall) + `check(false, "failed")`, Fail, "200 OK (BYE)"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, log := runLua(t, c.code)
			wantStatus(t, res, log, c.want)
			if c.cleanup == "" {
				if strings.Contains(log, "BYE sip:") {
					t.Errorf("unexpected BYE after PASS\n%s", log)
				}
			} else if !strings.Contains(log, c.cleanup) {
				t.Errorf("missing %q\n%s", c.cleanup, log)
			}
		})
	}
}

func TestHangupWhenInterrupted(t *testing.T) {
	const code = answeredCall + `
alice:ack(inv, ok)
fail("original failure")
`
	file := filepath.Join(t.TempDir(), "test.lua")
	if err := os.WriteFile(file, []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name, interruptOn string
		want              Status
		message           string
	}{
		{"during script", "ACK ", Error, "interrupted"},
		{"during cleanup", "BYE ", Fail, "original failure"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var log bytes.Buffer
			res := New(Options{Log: &log, Tap: func(_ time.Time, _, _ netip.AddrPort, packet []byte) {
				if bytes.HasPrefix(packet, []byte(c.interruptOn)) {
					cancel()
				}
			}}).Run(ctx, file)
			wantStatus(t, res, log.String(), c.want)
			if ctx.Err() == nil {
				t.Fatalf("never saw %s", c.interruptOn)
			}
			if !strings.Contains(log.String(), "ending the calls left up") || !strings.Contains(log.String(), c.message) {
				t.Errorf("expected interruption and cleanup with %q\n%s", c.message, log.String())
			}
		})
	}
}

// TestRetransmission plays a SUT that lost alice's INVITE: bob, with
// auto_retransmit = false, takes the INVITE and the copy alice sends T1
// later, then answers.
func TestRetransmission(t *testing.T) {
	res, log := runLua(t, `
local bob   = ua { name = "bob",   bind = "127.0.0.1:0", auto_retransmit = false }
local alice = ua { name = "alice", bind = "127.0.0.1:0",
                   remote = bob.local_ip .. ":" .. bob.local_port }
local inv = alice:send [[
INVITE sip:bob@{{remote_ip}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
From: <sip:alice@{{local_ip}}>;tag={{tag}}
To: <sip:bob@{{remote_ip}}>
Call-ID: {{call_id}}
CSeq: 1 INVITE
Contact: <sip:alice@{{local_ip}}:{{local_port}}>
]]
local first = bob:expect("INVITE")
local copy = bob:expect("INVITE")
check(copy.retransmission and not first.retransmission, "the second INVITE is a copy")
check(copy.time - first.time >= 450, "the copy came after T1: " .. (copy.time - first.time) .. " ms")
bob:reply(first, 200)
alice:ack(inv, alice:expect(200))
bob:expect("ACK")
`)
	wantStatus(t, res, log, Pass)
	if n := strings.Count(log, "INVITE sip:bob@127.0.0.1 (retransmission)"); n != 2 {
		t.Errorf("%d log lines of the copy, want 2 (alice sends it, bob takes it):\n%s", n, log)
	}
}

// TestRetransmissionTimers checks the Lua timer settings. With a provisional
// response, the next MESSAGE repeats at T2 instead of the default four seconds.
func TestRetransmissionTimers(t *testing.T) {
	res, log := runLua(t, `
local bob   = ua { name = "bob",   bind = "127.0.0.1:0", auto_retransmit = false }
local alice = ua { name = "alice", bind = "127.0.0.1:0", t1 = "40", t2 = 80,
                   remote = bob.local_ip .. ":" .. bob.local_port }
alice:send [[
MESSAGE sip:bob@{{remote_ip}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
From: <sip:alice@{{local_ip}}>;tag={{tag}}
To: <sip:bob@{{remote_ip}}>
Call-ID: {{call_id}}
CSeq: 1 MESSAGE
]]
local first = bob:expect("MESSAGE")
bob:reply(first, 100)
alice:expect(100)
local copy = bob:expect { "MESSAGE", timeout = 400 }
check(copy.retransmission, "expected a retransmission at T1")
copy = bob:expect { "MESSAGE", timeout = 500 }
check(copy.retransmission, "expected a retransmission at T2")
bob:reply(first, 200)
alice:expect(200)
`)
	wantStatus(t, res, log, Pass)
}

// dialogCall sets up a call for the dialog helpers: alice's INVITE gets a
// reliable 183, which she PRACKs, then a 200, which she ACKs. bob has no
// remote: his requests name alice's address with to.
const dialogCall = setup + `
local to_alice = alice.local_ip .. ":" .. alice.local_port
local invite = alice:send [[
INVITE sip:bob@{{remote_ip}}:{{remote_port}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
From: <sip:alice@{{local_ip}}>;tag={{tag}}
To: <sip:bob@{{remote_ip}}>
Call-ID: {{call_id}}
CSeq: 1 INVITE
Contact: <sip:alice@{{local_ip}}:{{local_port}}>
Supported: 100rel
Record-Route: <sip:first.example.org;lr>, <sip:second.example.org;lr>
]]
local inv = bob:expect("INVITE")
bob:reply(inv, 183, { headers = { Require = "100rel", RSeq = "7" } })
local early = alice:expect { 183, method = "INVITE" }
local prack = alice:prack(early)
check(prack.cseq == 2 and prack:header("RAck") == "7 1 INVITE", "PRACK:\n" .. tostring(prack))
check(prack.uri == early:contact_uri() and prack.to_tag == early.to_tag, "the PRACK goes to the 183's Contact")
bob:reply(bob:expect("PRACK"), 200)
alice:expect { 200, method = "PRACK" }
bob:reply(inv, 200)
local ok = alice:expect { 200, method = "INVITE" }
alice:ack(invite, ok)
bob:expect("ACK")
`

// TestDialogRequests checks bye, reinvite and prack: each request goes to
// the latest Contact of the other side, with the next CSeq of the UA in
// the dialog, from the UAC and from the UAS.
func TestDialogRequests(t *testing.T) {
	res, log := runLua(t, dialogCall+`
local moved = "sip:moved@" .. bob.local_ip .. ":" .. bob.local_port
local reinvite = alice:reinvite(ok, { sdp = "v=0\no=- 2 2 IN IP4 {{local_ip}}\ns=-\nc=IN IP4 {{local_ip}}\nt=0 0\nm=audio {{rtp_port}} RTP/AVP 0\n" })
local got = bob:expect("INVITE")
check(got.cseq == 3 and got.uri == ok:contact_uri() and got.to_tag == ok.to_tag, "alice's re-INVITE:\n" .. tostring(got))
check(got:header("Contact") == invite:header("Contact") and got.sdp ~= nil, "alice's re-INVITE has her Contact and the SDP")
bob:reply(got, 200, { headers = { Contact = "<" .. moved .. ">" } })
alice:ack(reinvite, alice:expect { 200, method = "INVITE" })
bob:expect("ACK")

local back = bob:reinvite(inv, { to = to_alice, headers = { Supported = "100rel" } })
local got2 = alice:expect("INVITE")
check(got2.cseq == 1 and got2.from_tag == ok.to_tag and got2.to_tag == ok.from_tag, "bob's re-INVITE:\n" .. tostring(got2))
check(got2.uri == invite:contact_uri() and got2:header("Contact") == "<" .. moved .. ">", "bob's re-INVITE has his new Contact")
alice:reply(got2, 183, { headers = { Require = "100rel", RSeq = "9" } })
bob:prack(bob:expect { 183, method = "INVITE" }, { to = to_alice })
local ack = alice:expect("PRACK")
check(ack.cseq == 2 and ack:header("RAck") == "9 1 INVITE", "bob's PRACK:\n" .. tostring(ack))
check(ack.from_tag == back.from_tag and ack.to_tag == back.to_tag, "PRACK must follow bob's re-INVITE")
check(ack:header("Route") == "<sip:first.example.org;lr>" and ack:copy("Route") == back:copy("Route"), "PRACK lost the dialog routes")
alice:reply(ack, 200)
bob:expect { 200, method = "PRACK" }
alice:reply(got2, 200)
bob:ack(back, bob:expect { 200, method = "INVITE" }, { to = to_alice })
alice:expect("ACK")

local bye = alice:bye(ok, { headers = { Reason = "Q.850;cause=16" } })
check(bye.cseq == 4 and bye.uri == moved and bye:header("Reason") == "Q.850;cause=16", "alice's BYE:\n" .. tostring(bye))
bob:reply(bob:expect("BYE"), 200)
alice:expect { 200, method = "BYE" }
`)
	wantStatus(t, res, log, Pass)

	for _, c := range []struct{ name, script, want string }{
		{"prack of a final response", `alice:prack(ok)`, "prack: want a provisional response to an INVITE, got 200 OK (INVITE)"},
		{"no call", `alice:bye(alice:render("BYE sip:x SIP/2.0\nCall-ID: other\n"))`, "bye: BYE sip:x is not in a call of UA alice"},
		{"PRACK from the UAS", `bob:prack(early)`, "prack: 183 Session Progress (INVITE) answers an INVITE UA bob received"},
		{"wrong INVITE", `early:set("CSeq", "99 INVITE")
alice:prack(early)`, "does not answer an INVITE UA alice sent"},
		{"unrelated request", `alice:bye(alice:render("OPTIONS sip:x SIP/2.0\nCall-ID: {{call_id}}\n"))`, "bye: OPTIONS sip:x is not in a dialog"},
		{"ended", `alice:bye(ok)
bob:reply(bob:expect("BYE"), 200)
alice:expect { 200, method = "BYE" }
alice:bye(ok)`, "bye: the dialog of 200 OK (INVITE) has ended"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, log := runLua(t, dialogCall+c.script)
			wantStatus(t, res, log, Error)
			if !strings.Contains(res.Err, c.want) {
				t.Errorf("error %q, want %q", res.Err, c.want)
			}
		})
	}
}

// TestEarlierCallIDsAreStray runs two files with one Runner. A request of
// the first file's call that reaches the second file, as a late
// retransmission from the SUT would, is stray there.
func TestEarlierCallIDsAreStray(t *testing.T) {
	const invite = `
alice:send [[
INVITE sip:bob@{{remote_ip}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
From: <sip:alice@{{local_ip}}>;tag={{tag}}
To: <sip:bob@{{remote_ip}}>
Call-ID: earlier-call
CSeq: 1 INVITE
]]
`
	dir := t.TempDir()
	var files []string
	for i, code := range []string{
		setup + invite + `bob:expect("INVITE")`,
		setup + invite + `bob:expect_none(200)`,
	} {
		file := filepath.Join(dir, fmt.Sprintf("file%d.lua", i+1))
		if err := os.WriteFile(file, []byte(code), 0o644); err != nil {
			t.Fatal(err)
		}
		files = append(files, file)
	}

	var log bytes.Buffer
	r := New(Options{Log: &log})
	for _, file := range files {
		wantStatus(t, r.Run(t.Context(), file), log.String(), Pass)
	}
	if !strings.Contains(log.String(), "INVITE sip:bob@127.0.0.1 (stray: not part of this test)") {
		t.Errorf("the second file must log the INVITE as stray:\n%s", log.String())
	}
}

// runWithRegistrar starts the registrar and passes its bound address to
// the client in vars.reg. It returns both results and logs.
func runWithRegistrar(t *testing.T, registrar, client string) (Result, Result, string) {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{"registrar": registrar, "client": client}
	for name, code := range files {
		files[name] = filepath.Join(dir, name+".lua")
		if err := os.WriteFile(files[name], []byte(code), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var regLog, clientLog bytes.Buffer // read once both runs are over
	ready := make(chan netip.AddrPort, 1)
	done := make(chan Result, 1)
	go func() {
		reg := New(Options{
			Log: &regLog,
			OnBind: func(addr netip.AddrPort) netip.AddrPort {
				ready <- addr
				return netip.AddrPort{}
			},
		})
		done <- reg.Run(ctx, files["registrar"])
		close(ready)
	}()
	addr, ok := <-ready
	if !ok {
		t.Fatalf("registrar stopped before binding:\n%s", regLog.String())
	}
	vars := map[string]string{"reg": addr.String(), "expires": "0"}
	res := New(Options{Vars: vars, Log: &clientLog}).Run(ctx, files["client"])
	regRes := <-done
	return res, regRes, clientLog.String() + "registrar:\n" + regLog.String()
}

func TestRegister(t *testing.T) {
	const registrar = `local registrar = ua { name = "registrar", bind = "127.0.0.1:0" }
`
	challenge := `registrar:reply(first, 401, { headers = { ["WWW-Authenticate"] = 'Digest realm="lab", nonce="n1", qop="auth"' } })
`
	for _, c := range []struct {
		name, registrar, client string
		want                    Status
		msg                     string // the client's failure or error
	}{
		{"challenge, then unregister", registrar + `
local first = registrar:expect("REGISTER")
check_no_header(first, "Authorization")
` + challenge + `
local reg = registrar:expect("REGISTER")
check(reg.cseq == 2 and reg.call_id == first.call_id, "the second REGISTER continues the first")
check_header(reg, "Authorization", 'username="1001"')
check_header(reg, "Authorization", 'uri="sip:127.0.0.1"')
check_header(reg, "Contact", "<sip:1001@127.0.0.1:")
check_header_match(reg, "Expires", "^3600$")
registrar:reply(reg, 200, { headers = { Contact = reg:header("Contact") .. ";expires=3600" } })
local unreg = registrar:expect("REGISTER")
check(unreg.cseq == 3 and unreg.call_id == first.call_id, "the unregister continues the registration")
check_header_match(unreg, "Expires", "^0$")
registrar:reply(unreg, 200)
`, `local bob = ua { name = "bob", remote = vars.reg }
local ok = bob:register { user = 1001, password = "secret" }
check(ok:param("Contact", "expires") == "3600", "the binding is not kept")
bob:register { user = "1001", password = "secret", expires = vars.expires }
`, Pass, ""},
		{"missing password", registrar + `local first = registrar:expect("REGISTER")
` + challenge, `local bob = ua { name = "bob", remote = vars.reg }
bob:register { user = "1001" }
`, Error, "register{} has no password"},
		{"refused", registrar + `local first = registrar:expect("REGISTER")
` + challenge + `first = registrar:expect("REGISTER")
` + challenge, `local bob = ua { name = "bob", remote = vars.reg }
bob:register { user = "1001", password = "" }
`, Fail, "register: 401 Unauthorized (REGISTER) refused the credentials of 1001"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, reg, log := runWithRegistrar(t, c.registrar, c.client)
			wantStatus(t, reg, log, Pass)
			wantStatus(t, res, log, c.want)
			got := res.Err
			if len(res.Failures) > 0 {
				got = res.Failures[0].Msg
			}
			if !strings.Contains(got, c.msg) {
				t.Errorf("got %q, want %q\n%s", got, c.msg, log)
			}
		})
	}
}

// mediaSetup waits for the receiver to process packets on its own goroutine.
const mediaSetup = setup + `
local function waitForPackets(pt, count)
  for i = 1, 100 do
    local stats = bob.rtp:stats()
    if stats.payload_types[pt] >= count then return stats end
    sleep(10)
  end
  fail("timed out waiting for " .. count .. " packets of type " .. pt)
end
`

// TestDTMF checks a.rtp:dtmf: it returns once the last digit is sent, and
// refuses an SDP without telephone-event. The receiver decodes the digits,
// and counts the packets per payload type: each 40 ms digit is 2 event
// packets, and its end packet twice more.
func TestDTMF(t *testing.T) {
	const offer = mediaSetup + `
local function offer(port, formats, rtpmap)
  return sdp.parse("v=0\no=- 1 1 IN IP4 127.0.0.1\ns=-\nc=IN IP4 127.0.0.1\nt=0 0\n" ..
                   "m=audio " .. port .. " RTP/AVP " .. formats .. "\n" .. rtpmap)
end
local event = "a=rtpmap:101 telephone-event/8000\n"
`
	res, log := runLua(t, offer+`
bob.rtp:start { remote_sdp = offer(alice.rtp_port, "0 101", event) }
alice.rtp:start { remote_sdp = offer(bob.rtp_port, "0 101", event) }
alice.rtp:dtmf("12", { duration = 40, pause = 200 })
alice.rtp:stop()
local st = waitForPackets(101, 8)
check(st.digits == "12", "bob got digits " .. st.digits)
check(st.payload_types[101] == 8, "bob got " .. st.payload_types[101] .. " events")
check(st.payload_types[0] > 0 and st.payload_types[8] == 0, "bob got the wrong audio")
check(st.received == st.payload_types[0] + st.payload_types[101], "bob got other packets")
`)
	wantStatus(t, res, log, Pass)
	if res.Duration < 280*time.Millisecond {
		t.Errorf("took %v: dtmf returns once the digits are sent (2 x 40 ms, a 200 ms pause)", res.Duration)
	}

	res, log = runLua(t, offer+`
alice.rtp:start { remote_sdp = offer(bob.rtp_port, "0 101", event) }
alice.rtp:dtmf("12", { pause = 20 })
`)
	wantStatus(t, res, log, Error)
	if !strings.Contains(res.Err, "pause must be at least 40 ms") {
		t.Errorf("error %q, want minimum pause", res.Err)
	}

	res, log = runLua(t, offer+`
alice.rtp:start { remote_sdp = offer(bob.rtp_port, "0", "") }
alice.rtp:dtmf("1")
`)
	wantStatus(t, res, log, Error)
	if !strings.Contains(res.Err, "the SDP has no telephone-event") {
		t.Errorf("error %q, want missing telephone-event", res.Err)
	}
}

// TestRTPEcho checks send = "echo": alice gets back every packet she
// sent, with her own sequence numbers, so none counts as lost.
func TestRTPEcho(t *testing.T) {
	res, log := runLua(t, mediaSetup+`
local function audio(port)
  return sdp.parse("c=IN IP4 127.0.0.1\nm=audio " .. port .. " RTP/AVP 0\n")
end
bob.rtp:start { remote_sdp = audio(alice.rtp_port), send = "echo" }
alice.rtp:start { remote_sdp = audio(bob.rtp_port), send = "tone" }
waitForPackets(0, 10)
alice.rtp:stop()
sleep(100)
bob.rtp:stop()
local a, b = alice.rtp:stats(), bob.rtp:stats()
check(b.sent == b.received, "bob sent " .. b.sent .. " packets for " .. b.received)
check(a.received == a.sent and a.lost == 0, "alice got " .. a.received .. " of " .. a.sent .. ", " .. a.lost .. " lost")
`)
	wantStatus(t, res, log, Pass)
}

// TestRTCP checks rtp:start{ rtcp = true }: alice and bob read each
// other's reports, on the port after the RTP port, or on the RTP port when
// both SDPs of each side carry a=rtcp-mux. RTCP sent on the RTP port to a
// side that has not negotiated rtcp-mux counts as RTP. a=rtcp (RFC 3605)
// moves the destination, and a malformed one fails only a UA that sends
// RTCP.
func TestRTCP(t *testing.T) {
	const prelude = setup + `
local function audio(port, extra)
  return sdp.parse("c=IN IP4 127.0.0.1\nm=audio " .. port .. " RTP/AVP 0\n" .. (extra or ""))
end
local mux = "a=rtcp-mux\n"
local function checkReport(st, peer)
  local r = st.rtcp
  check(r.received >= 2 and r.sent >= 2, "received " .. r.received .. ", sent " .. r.sent)
  check(r.sender ~= nil and r.sender.packets > 0, "no SR")
  check(r.report ~= nil and r.report.lost == 0 and r.report.fraction_lost == 0, "loss reported")
  check(r.report ~= nil and r.report.rtt ~= nil and r.report.rtt >= 0, "no round-trip time")
  check(r.cname == peer .. "@127.0.0.1", "cname " .. tostring(r.cname))
  check(not r.bye, "BYE before the end")
  check(st.payload_types[72] == 0 and st.payload_types[73] == 0, "RTCP counted as RTP")
end
`
	for _, c := range []struct {
		name, script string
		want         Status
		msg          string
	}{
		{"own port", `
alice.rtp:start { remote_sdp = audio(bob.rtp_port), send = "tone", rtcp = true, rtcp_interval = 100 }
bob.rtp:start   { remote_sdp = audio(alice.rtp_port), rtcp = true, rtcp_interval = 100 }
sleep(450)
checkReport(alice.rtp:stats(), "bob")
checkReport(bob.rtp:stats(), "alice")
`, Pass, ""},
		{"rtcp-mux", `
alice.rtp:start { remote_sdp = audio(bob.rtp_port, mux), local_sdp = audio(alice.rtp_port, mux), rtcp = true, rtcp_interval = 100 }
bob.rtp:start   { remote_sdp = audio(alice.rtp_port, mux), local_sdp = audio(bob.rtp_port, mux), rtcp = true, rtcp_interval = 100 }
sleep(450)
checkReport(alice.rtp:stats(), "bob")
checkReport(bob.rtp:stats(), "alice")
`, Pass, ""},
		{"rtcp-mux on one side", `
alice.rtp:start { remote_sdp = audio(bob.rtp_port, mux), local_sdp = audio(alice.rtp_port, mux), rtcp = true, rtcp_interval = 100 }
bob.rtp:start   { remote_sdp = audio(alice.rtp_port, mux) }
sleep(250)
local st = bob.rtp:stats()
check(st.rtcp.received == 0 and st.rtcp.sent == 0, "bob: " .. st.rtcp.received .. " RTCP received, " .. st.rtcp.sent .. " sent")
check(st.payload_types[72] > 0, "alice's SR does not count as RTP")
`, Pass, ""},
		{"a=rtcp", `
alice.rtp:start { remote_sdp = audio(bob.rtp_port, "a=rtcp:" .. bob.rtp_port .. " IN IP4 127.0.0.1\n"), rtcp = true, rtcp_interval = 100 }
sleep(250)
check(bob.rtp:stats().payload_types[72] > 0, "alice's SR did not go to the RTP port")
`, Pass, ""},
		{"malformed a=rtcp", `alice.rtp:start { remote_sdp = audio(bob.rtp_port, "a=rtcp:x\n"), rtcp = true }`, Fail, "rtp:start: a=rtcp:x is not a port with an optional IN IP4 address"},
		{"unused a=rtcp", `alice.rtp:start { remote_sdp = audio(bob.rtp_port, "a=rtcp:x\n") }`, Pass, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, log := runLua(t, prelude+c.script)
			wantStatus(t, res, log, c.want)
			if c.msg != "" && (len(res.Failures) == 0 || !strings.Contains(res.Failures[0].Msg, c.msg)) {
				t.Errorf("failures %+v, want %q", res.Failures, c.msg)
			}
		})
	}
}

// TestRTPStartCodec checks the codec rtp:start sends: PCMA by default,
// an explicit codec, the codec common to local_sdp, and FAIL when the
// chosen codec or a common stream is missing.
func TestRTPStartCodec(t *testing.T) {
	const descriptions = mediaSetup + `
local target = sdp.parse("c=IN IP4 127.0.0.1\nm=audio 4000 RTP/AVP 18\nm=audio " ..
  bob.rtp_port .. " RTP/AVP 0 8\n")
local peer = sdp.parse("c=IN IP4 127.0.0.1\nm=audio " .. alice.rtp_port .. " RTP/AVP 0 8\n" ..
                       "m=audio " .. bob.rtp_port .. " RTP/AVP 0 8\n")
local mine = sdp.parse("m=audio 0 RTP/AVP 8\nm=audio " .. alice.rtp_port .. " RTP/AVP 0\n")
local function receives(pt)
  local st = waitForPackets(pt, 1)
  alice.rtp:stop()
  check(st.payload_types[pt] == st.received, "expected only payload type " .. pt .. ", got " ..
    st.payload_types[pt] .. " of " .. st.received .. " packets")
end
`
	for _, c := range []struct {
		name, script string
		status       Status
		want         string
	}{
		{"default", `alice.rtp:start { remote_sdp = target }
receives(8)`, Pass, ""},
		{"explicit", `alice.rtp:start { remote_sdp = target, codec = 0 }
receives(0)`, Pass, ""},
		{"common to local_sdp", `alice.rtp:start { remote_sdp = peer, local_sdp = mine }
receives(0)
check(alice.rtp:stats().received == 0, "RTP on the declined stream")`, Pass, ""},
		{"missing from the remote SDP", `local offer = sdp.parse("c=IN IP4 127.0.0.1\nm=audio " .. bob.rtp_port .. " RTP/AVP 8 101\n")
alice.rtp:start { remote_sdp = offer, codec = "0" }`, Fail, "selected payload type 0 is missing from remote SDP audio formats [8 101]"},
		{"not negotiated", `alice.rtp:start { remote_sdp = peer, local_sdp = mine, codec = 8 }`, Fail,
			"selected payload type 8 is missing from negotiated audio formats [0]"},
		{"no common stream", `peer.media[2].port = 0
alice.rtp:start { remote_sdp = peer, local_sdp = mine }`, Fail, "no common PCMU or PCMA audio stream"},
	} {
		t.Run(c.name, func(t *testing.T) {
			script := descriptions + c.script + "\n"
			if c.status == Fail {
				script += `error("continued after a failed rtp:start")` + "\n"
			}
			res, log := runLua(t, script)
			wantStatus(t, res, log, c.status)
			if !strings.Contains(log, c.want) {
				t.Errorf("missing %q in log:\n%s", c.want, log)
			}
		})
	}
}

// wavFile returns a WAV file of 16-bit PCM samples, 8 kHz mono.
func wavFile(samples []int16) []byte {
	le16, le32 := binary.LittleEndian.AppendUint16, binary.LittleEndian.AppendUint32
	b := append(le32([]byte("RIFF"), uint32(36+2*len(samples))), "WAVEfmt "...)
	b = le16(le16(le32(b, 16), 1), 1)
	b = le16(le16(le32(le32(b, 8000), 16000), 2), 16)
	b = le32(append(b, "data"...), uint32(2*len(samples)))
	for _, v := range samples {
		b = le16(b, uint16(v))
	}
	return b
}

// TestRTPSendFile checks send with a file, whose relative path starts at
// the scenario's directory: a WAV file goes in the negotiated codec, then
// silence; a pcap goes datagram by datagram, as they are, at their times.
// A file that cannot be read is an ERROR.
func TestRTPSendFile(t *testing.T) {
	dir := t.TempDir()
	cycle := []int16{0, 5657, 8000, 5657, 0, -5657, -8000, -5657}
	for name, data := range map[string][]byte{
		"tone.wav": wavFile(slices.Repeat(cycle, 20)),
		"bad.wav":  []byte("RIFX"),
		"bad.pcap": []byte("not a capture"),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	src, dst := netip.MustParseAddrPort("192.0.2.1:4000"), netip.MustParseAddrPort("192.0.2.2:4000")
	captured := []capture.Datagram{
		{Time: time.Unix(1000, 0), Src: src, Dst: dst, Payload: []byte("\x80\x08\x00\x01 an RTP header and payload")},
		{Time: time.Unix(1000, 100e6), Src: src, Dst: dst, Payload: []byte("not RTP, 100 ms later")},
	}
	if err := capture.Write(filepath.Join(dir, "call.pcap"), captured); err != nil {
		t.Fatal(err)
	}
	type arrival struct {
		datagram []byte
		at       time.Time
	}
	run := func(send string) (Result, string, []arrival) {
		peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { peer.Close() })
		var got []arrival
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				buf := make([]byte, 1500)
				if err := peer.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
					return
				}
				n, err := peer.Read(buf)
				if err != nil {
					return
				}
				got = append(got, arrival{buf[:n], time.Now()})
			}
		}()
		file := filepath.Join(dir, "test.lua")
		code := fmt.Sprintf(`
local a = ua { name = "alice", bind = "127.0.0.1:0" }
a.rtp:start { remote_sdp = sdp.parse("c=IN IP4 127.0.0.1\nm=audio %d RTP/AVP 8\n"), send = %q }
sleep(150)
`, peer.LocalAddr().(*net.UDPAddr).Port, send)
		if err := os.WriteFile(file, []byte(code), 0o644); err != nil {
			t.Fatal(err)
		}
		var log bytes.Buffer
		res := New(Options{Log: &log}).Run(t.Context(), file)
		<-done
		return res, log.String(), got
	}

	res, log, got := run("tone.wav")
	wantStatus(t, res, log, Pass)
	tone, silence := bytes.Repeat([]byte{0xd5, 0x83, 0x8a, 0x83, 0xd5, 0x03, 0x0a, 0x03}, 20), bytes.Repeat([]byte{0xd5}, 160)
	for i, want := range [][]byte{tone, silence} {
		if i >= len(got) || len(got[i].datagram) != 172 || !bytes.Equal(got[i].datagram[12:], want) {
			t.Fatalf("packet %d of %d: want 12 bytes of header and % x...", i+1, len(got), want[:8])
		}
	}

	res, log, got = run("call.pcap")
	wantStatus(t, res, log, Pass)
	if len(got) != 2 || string(got[0].datagram) != string(captured[0].Payload) || string(got[1].datagram) != string(captured[1].Payload) {
		t.Fatalf("sent %d datagrams, want the 2 captured, as they are", len(got))
	}
	if gap := got[1].at.Sub(got[0].at); gap < 90*time.Millisecond || gap > 110*time.Millisecond {
		t.Errorf("datagrams %v apart, want the captured 100 ms", gap)
	}

	for name, want := range map[string]string{"bad.wav": "bad.wav: not a WAV file", "bad.pcap": "bad.pcap: "} {
		res, log, _ = run(name)
		wantStatus(t, res, log, Error)
		if !strings.Contains(res.Err, want) {
			t.Errorf("error %q, want %q", res.Err, want)
		}
	}
}

func TestSendContentLength(t *testing.T) {
	res, log := runLua(t, setup+`
local m = alice:render [[
MESSAGE sip:bob@x SIP/2.0
Call-ID: {{call_id}}
CSeq: 1 MESSAGE
]]
m.body = "aé"
m:set("Content-Length", "1")
local raw = alice:send(m, nil, { raw = true })
check(raw:header("Content-Length") == "1", "raw send keeps the supplied length")
check(bob:expect("MESSAGE").body == "a", "receiver respects the raw length")

local sent = alice:send(m)
check(sent:header("Content-Length") == "3", "normal send counts bytes")
check(bob:expect("MESSAGE").body == m.body, "receiver gets the full body")
check(m:header("Content-Length") == "1", "sending leaves the original unchanged")
`)
	wantStatus(t, res, log, Pass)
}

func TestVerbose(t *testing.T) {
	file := filepath.Join(t.TempDir(), "verbose.lua")
	code := setup + `
alice:send [[
MESSAGE sip:bob@x SIP/2.0
Call-ID: verbose-1
CSeq: 1 MESSAGE
]]
bob:expect("MESSAGE")
`
	if err := os.WriteFile(file, []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	res := New(Options{Log: &log, Verbose: true}).Run(t.Context(), file)
	wantStatus(t, res, log.String(), Pass)
	const message = "    MESSAGE sip:bob@x SIP/2.0\n    Call-ID: verbose-1\n    CSeq: 1 MESSAGE\n    Content-Length: 0\n"
	if strings.Count(log.String(), message) != 2 || strings.Contains(log.String(), "\r") {
		t.Errorf("the sent and the received MESSAGE must be logged in full, indented, without CR:\n%s", log.String())
	}
}
