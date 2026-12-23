package runner

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

// TestExpectNone fails on a message that comes during the wait, here a
// repeat after T1 of a lost send, and on one queued before it, as during
// another UA's wait.
func TestExpectNone(t *testing.T) {
	const send = `
local bob   = ua { name = "bob",   bind = "127.0.0.1:0" }
local alice = ua { name = "alice", bind = "127.0.0.1:0", t1 = 100,
                   remote = bob.local_ip .. ":" .. bob.local_port }
bob:expect_none(50)
alice:send([[
MESSAGE sip:bob@x SIP/2.0
Call-ID: {{call_id}}
CSeq: 1 MESSAGE
]], nil, { lose = %t })
`
	for _, c := range []struct {
		name, wait, want, end string
		lose                  bool
	}{
		{"during the wait", "bob:expect_none(1000)", "expect_none: unexpected MESSAGE sip:bob@x within 1000 ms", "", true},
		{"before the wait", "sleep(100)\nbob:expect_none(0)", "expect_none: unexpected MESSAGE sip:bob@x, already received ", " ms earlier", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, log := runLua(t, fmt.Sprintf(send, c.lose)+c.wait+"\nlog(\"not reached\")\n")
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

func TestOptionalExpect(t *testing.T) {
	res, log := runLua(t, setup+`
check(bob:expect { "MESSAGE", timeout = 50, optional = true } == nil, "a timeout must return nil")
alice:send [[
MESSAGE sip:bob@x SIP/2.0
Call-ID: {{call_id}}
CSeq: 1 MESSAGE
]]
local m = bob:expect { "MESSAGE", optional = true }
check(m and m.cseq == 1, "expect must return the matching message")
bob:reply(m, 200)
alice:expect { 486, optional = true }
log("not reached")
`)
	wantStatus(t, res, log, Fail)
	if len(res.Failures) != 1 || !strings.Contains(res.Failures[0].Msg, "expect 486: unexpected 200") {
		t.Errorf("an unexpected message must still fail, failures %+v", res.Failures)
	}
	if !strings.Contains(log, "bob  expect MESSAGE: timeout after 50 ms (optional)") {
		t.Errorf("the timeout must be logged:\n%s", log)
	}
	if strings.Contains(log, "not reached") {
		t.Error("an unexpected message must stop the file")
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
		{"auto_options", `ua { name = "carol", auto_options = "false" }`, `auto_options must be true or false, got "false"`},
		{"auto_answer", `ua { name = "carol", auto_answer = "false" }`, `auto_answer must be true or false, got "false"`},
		{"auto_retransmit", `ua { name = "carol", auto_retransmit = "false" }`, `auto_retransmit must be true or false, got "false"`},
		{"t1 type", `ua { name = "carol", t1 = "fast" }`, `t1 must be a number, got "fast"`},
		{"t1 zero", `ua { name = "carol", t1 = 0 }`, "t1 must be above 0, got 0"},
		{"t2 below t1", `ua { name = "carol", t1 = 5000 }`, "t2 (4000) must be at least t1 (5000)"},
		{"send lose", `alice:send(tpl, nil, {lose = "true"})`, `lose must be true or false, got "true"`},
		{"reply lose", `alice:reply(req, 200, {lose = 1})`, `lose must be true or false, got "1"`},
		{"method", `bob:expect { 200, method = false, timeout = 0 }`, "method must be a string"},
		{"optional", `bob:expect { "MESSAGE", timeout = 0, optional = "false" }`, `optional must be true or false, got "false"`},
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
		{"codec", `alice.rtp:start { to = target, codec = false }`, "codec must be a string or number"},
		{"local_sdp", `alice.rtp:start { to = target, local_sdp = false }`, "local_sdp must be an SDP object"},
		{"send", `alice.rtp:start { to = target, send = false }`, "send must be a string"},
		{"unknown ua option", `ua { name = "carol", auto_anwer = true }`, `ua: unknown option "auto_anwer"`},
		{"unknown expect option", `bob:expect { 200, "BYE", methdo = "INVITE", optional = true, timeout = 0 }`, `expect: unknown option "methdo"`},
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

func TestAutoAnswer(t *testing.T) {
	res, log := runLua(t, `
local bob   = ua { name = "bob",   bind = "127.0.0.1:0", auto_answer = true }
local alice = ua { name = "alice", bind = "127.0.0.1:0", auto_answer = true,
                   remote = bob.local_ip .. ":" .. bob.local_port }
local inv = alice:send [[
INVITE sip:bob@{{remote_ip}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
From: <sip:alice@{{local_ip}}>;tag={{tag}}
To: <sip:bob@{{remote_ip}}>
Call-ID: {{call_id}}
CSeq: 1 INVITE
Contact: <sip:alice@{{local_ip}}:{{local_port}};transport=udp>
]]
local contact = "<sip:bob@" .. bob.local_ip .. ":" .. bob.local_port .. ">"
bob:reply(bob:expect("INVITE"), 200, { headers = { Contact = contact } })
local ok = alice:expect(200)
alice:ack(inv, ok)
bob:expect("ACK")

bob:send([[
UPDATE {{inv:contact_uri()}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
From: {{ok:header("To")}}
To: {{ok:header("From")}}
Call-ID: {{ok.call_id}}
CSeq: 1 UPDATE
Contact: {{ok:header("Contact")}}
]], { ok = ok, inv = inv }, { to = alice.local_ip .. ":" .. alice.local_port })
local reply = bob:expect { 200, method = "UPDATE" }
check(reply:header("Contact") == inv:header("Contact"), "UPDATE must preserve the caller's Contact")

local to, cseq = ok:header("To"), 1
local function request(method, headers, to_header)
  cseq = cseq + 1
  return alice:render([[
{{method}} sip:bob@{{remote_ip}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
From: <sip:alice@{{local_ip}}>;tag={{tag}}
To: {{to}}
Call-ID: {{call_id}}
CSeq: {{cseq}} {{method}}
{{headers}}
]], { method = method, cseq = cseq, to = to_header or to, headers = headers or "" })
end

for _, method in ipairs { "INFO", "NOTIFY", "OPTIONS", "UPDATE" } do
  alice:send(request(method))
  local resp = alice:expect { 200, method = method }
  if method == "UPDATE" then
    check(resp:header("Contact") == contact, "UPDATE must preserve the callee's Contact")
  end
end
alice:send(request("UPDATE", "Supported: timer\nSession-Expires: 90"))
local refresh = alice:expect { 200, method = "UPDATE" }
check(refresh:header("Session-Expires") == "90;refresher=uac", "the SUT must stay the refresher")
check_header(refresh, "Require", "timer")
bob:expect_none(100)

local offer = request("UPDATE")
offer:set("Content-Type", "application/sdp")
offer.body = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n"
for _, m in ipairs {
  offer,
  request("UPDATE", "Supported: timer\nSession-Expires: 1800;refresher=uas"),
  request("UPDATE", "Supported: timer\nSession-Expires: bogus"),
  request("UPDATE", "Supported: timer\nSession-Expires: 89;refresher=uac"),
  request("UPDATE", "Supported: timer\nSession-Expires:"),
  request("INFO", "Require: foo"),
  request("INFO", nil, "<sip:bob@" .. bob.local_ip .. ">;tag=wrong"),
} do
  alice:send(m)
  bob:reply(bob:expect(m.method), 403)
  alice:expect { 403, method = m.method }
end

alice:send(request("BYE"))
bob:reply(bob:expect("BYE"), 200)
alice:expect { 200, method = "BYE" }
alice:send(request("INFO"))
bob:reply(bob:expect("INFO"), 481)
alice:expect { 481, method = "INFO" }

alice:new_call()
alice:send(request("INFO"))
alice:expect_none(200)
`)
	wantStatus(t, res, log, Pass)
	if n := strings.Count(log, "(answered 200 automatically)"); n != 6 {
		t.Errorf("%d requests answered automatically, want 6\n%s", n, log)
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

// TestPacketLoss loses alice's INVITE and her ACK: the INVITE arrives as
// her repeat after T1, the ACK as her answer to bob's next copy of the 200.
func TestPacketLoss(t *testing.T) {
	res, log := runLua(t, `
local bob   = ua { name = "bob",   bind = "127.0.0.1:0", t1 = 50 }
local alice = ua { name = "alice", bind = "127.0.0.1:0", t1 = 50,
                   remote = bob.local_ip .. ":" .. bob.local_port }
local invite = alice:send([[
INVITE sip:bob@{{remote_ip}}:{{remote_port}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
From: <sip:alice@{{local_ip}}>;tag={{tag}}
To: <sip:bob@{{remote_ip}}>
Call-ID: {{call_id}}
CSeq: 1 INVITE
Contact: <sip:alice@{{local_ip}}:{{local_port}}>
]], nil, { lose = true })
local inv = bob:expect("INVITE")
check(inv.time - invite.time >= 45, "the INVITE came after T1")
bob:reply(inv, 200)
local ok = alice:expect { 200, method = "INVITE" }

local ack = alice:ack(invite, ok, { lose = true })
check(bob:expect("ACK").time - ack.time >= 45, "the ACK came with the next copy of the 200")
`)
	wantStatus(t, res, log, Pass)
	for _, want := range []string{
		" (lost)\n", "WARN retransmission of 200 OK (INVITE)\n", "ACK sip:127.0.0.1:",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("log has no %q:\n%s", want, log)
		}
	}
	if n := strings.Count(log, "(lost)"); n != 2 {
		t.Errorf("%d lost messages in the log, want 2:\n%s", n, log)
	}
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
bob.rtp:start { to = offer(alice.rtp_port, "0 101", event) }
alice.rtp:start { to = offer(bob.rtp_port, "0 101", event) }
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
alice.rtp:start { to = offer(bob.rtp_port, "0 101", event) }
alice.rtp:dtmf("12", { pause = 20 })
`)
	wantStatus(t, res, log, Error)
	if !strings.Contains(res.Err, "pause must be at least 40 ms") {
		t.Errorf("error %q, want minimum pause", res.Err)
	}

	res, log = runLua(t, offer+`
alice.rtp:start { to = offer(bob.rtp_port, "0", "") }
alice.rtp:dtmf("1")
`)
	wantStatus(t, res, log, Error)
	if !strings.Contains(res.Err, "the SDP has no telephone-event") {
		t.Errorf("error %q, want missing telephone-event", res.Err)
	}
}

// TestRTPStartUsesExplicitCodec checks that selecting PCMU overrides
// the preference for PCMA on the first compatible audio stream.
func TestRTPStartUsesExplicitCodec(t *testing.T) {
	res, log := runLua(t, mediaSetup+`
local target = sdp.parse("c=IN IP4 127.0.0.1\nm=audio 4000 RTP/AVP 18\nm=audio " ..
  bob.rtp_port .. " RTP/AVP 0 8\n")
alice.rtp:start { to = target, codec = 0 }
local st = waitForPackets(0, 1)
alice.rtp:stop()
check(st.received > 0, "bob got no RTP on the G.711 stream")
check(st.payload_types[0] == st.received, "expected only PCMU, got " .. st.payload_types[0] .. " of " .. st.received .. " packets")
`)
	wantStatus(t, res, log, Pass)
}

// TestRTPStartWithLocalSDP checks that the receiver gets only the common
// codec on the stream accepted by both sides.
func TestRTPStartWithLocalSDP(t *testing.T) {
	const descriptions = mediaSetup + `
local peer = sdp.parse("c=IN IP4 127.0.0.1\nm=audio " .. alice.rtp_port .. " RTP/AVP 0 8\n" ..
                       "m=audio " .. bob.rtp_port .. " RTP/AVP 0 8\n")
local mine = sdp.parse("m=audio 0 RTP/AVP 8\nm=audio " .. alice.rtp_port .. " RTP/AVP 0\n")
`
	res, log := runLua(t, descriptions+`
alice.rtp:start { to = peer, local_sdp = mine }
local st = waitForPackets(0, 1)
alice.rtp:stop()
check(st.received > 0 and st.payload_types[0] == st.received, "expected PCMU on the second stream")
check(alice.rtp:stats().received == 0, "RTP on the declined stream")
`)
	wantStatus(t, res, log, Pass)

	for _, c := range []struct{ name, script, want string }{
		{"unnegotiated codec", `alice.rtp:start { to = peer, local_sdp = mine, codec = 8 }`, "selected payload type 8 is missing from negotiated audio formats [0]"},
		{"no common stream", `peer.media[2].port = 0
alice.rtp:start { to = peer, local_sdp = mine }`, "no common PCMU or PCMA audio stream"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, log := runLua(t, descriptions+c.script+`
error("continued after failed negotiation")
`)
			wantStatus(t, res, log, Fail)
			if !strings.Contains(log, c.want) {
				t.Errorf("missing %q in failure log:\n%s", c.want, log)
			}
		})
	}
}

func TestRTPStartRejectsUnmatchedCodec(t *testing.T) {
	res, log := runLua(t, setup+`
local offer = sdp.parse("c=IN IP4 127.0.0.1\nm=audio " .. bob.rtp_port .. " RTP/AVP 8 101\n")
alice.rtp:start { to = offer, codec = "0" }
error("continued after codec mismatch")
`)
	wantStatus(t, res, log, Fail)
	if !strings.Contains(log, "selected payload type 0 is missing from peer SDP audio formats [8 101]") {
		t.Errorf("missing codec mismatch in failure log:\n%s", log)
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
