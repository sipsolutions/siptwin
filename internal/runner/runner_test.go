package runner

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func counterIDs() func() string {
	var n atomic.Int64
	return func() string { return fmt.Sprintf("id%d", n.Add(1)) }
}

// runLua runs a script and returns its result and log.
func runLua(t *testing.T, code string) (Result, string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "test.lua")
	if err := os.WriteFile(file, []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	res := New(Options{Log: &log, NewID: counterIDs()}).Run(t.Context(), file)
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
local sent = alice:send [[
MESSAGE sip:bob@{{remote_ip}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
X-Same-Branch: {{branch}}
{{empty}}
Call-ID: {{call_id}}
CSeq: 1 MESSAGE
X-Literal: {{"{{"}}x}}
X-Adjacent: a{{1}}{{2}}b
]]
local got = bob:expect("MESSAGE")
check(tostring(got) == tostring(sent), "bob must receive what alice sent")
check(got:header("X-Same-Branch") == got:branch(), "one render uses one branch")
check(got:header("X-Literal") == "{{x}}", "literal {{")
check(got:header("X-Adjacent") == "a12b", "adjacent expressions")
check(got:header("Content-Length") == "0", "Content-Length is added")
check(not string.find(tostring(got), "\r\n\r\n.", 1), "the message ends with the empty line")
check(select(2, string.gsub(tostring(got), "\r\n\r\n", "")) == 1, "exactly one empty line")

alice:send [[
MESSAGE sip:bob@x SIP/2.0
Call-ID: {{call_id}}
CSeq: 2 MESSAGE
Content-Type: application/sdp

v=0
m=audio 1 RTP/AVP 0
]]
check(bob:expect("MESSAGE").body == "v=0\r\nm=audio 1 RTP/AVP 0\r\n", "SDP bodies get CRLF")

alice:send [[
MESSAGE sip:bob@x SIP/2.0
Call-ID: {{call_id}}
CSeq: 3 MESSAGE
Content-Type: text/plain

hello
world
]]
local text = bob:expect("MESSAGE")
check(text.body == "hello\nworld\n", "other bodies are kept as written")
check(text:header("Content-Length") == "12", "Content-Length counts the body")
`)
	wantStatus(t, res, log, Pass)
}

func TestUnclosedExpression(t *testing.T) {
	res, log := runLua(t, setup+`
alice:render("MESSAGE sip:bob@x SIP/2.0\nX-Value: {{tag}} {{unfinished")
`)
	wantStatus(t, res, log, Error)
	if !strings.Contains(res.Err, `template: "{{unfinished" has no closing }}`) {
		t.Errorf("error %q must identify the unclosed expression", res.Err)
	}
}

func TestNameLookup(t *testing.T) {
	res, log := runLua(t, setup+`
x = "global"
n = 1
local tpl = [[
MESSAGE sip:bob@x SIP/2.0
Call-ID: {{call_id}}
CSeq: {{n}} MESSAGE
X-Value: {{x}}
]]
alice:send(tpl)
check(bob:expect("MESSAGE"):header("X-Value") == "global", "globals are visible")
n = 2
alice:send(tpl, { x = "vars" })
check(bob:expect("MESSAGE"):header("X-Value") == "vars", "the vars table wins")
`)
	wantStatus(t, res, log, Pass)

	// Locals are never visible, so a local declared after a loop cannot be
	// paired with a wrong value by gopher-lua's debug information.
	res, log = runLua(t, setup+`
for _, v in ipairs { 1, 2 } do end
local hidden = "local"
alice:send [[
MESSAGE sip:bob@x SIP/2.0
X-Value: {{hidden}}
]]
`)
	wantStatus(t, res, log, Error)
	if !strings.Contains(res.Err, "'hidden' is nil") || !strings.Contains(res.Err, "send(tpl, {hidden = hidden})") {
		t.Errorf("error %q must say how to pass a local", res.Err)
	}
}

func TestUnknownNameIsAnError(t *testing.T) {
	res, log := runLua(t, setup+`
alice:send [[
MESSAGE sip:bob@x SIP/2.0
X-Value: {{nope:thing()}}
]]
`)
	wantStatus(t, res, log, Error)
	if !strings.Contains(res.Err, "test.lua:6: template {{nope:thing()}}: 'nope' is nil") {
		t.Errorf("error %q must name the line, the template and the name", res.Err)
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
bob:reply(inv, 180, { reason = "Ringing Loudly", headers = "X-B: 2\nX-A: 1\nX-A: 3" })
bob:reply(inv, 200, { headers = { ["X-Echo"] = inv.from_user }, remove = { "Record-Route" },
                      sdp = "v=0\nc=IN IP4 {{local_ip}}\nm=audio {{rtp_port}} RTP/AVP 0" })

local trying = alice:expect(100)
check(trying.to_tag == nil, "no To tag on 100")
check(trying:header("Contact") == nil and trying:header("Record-Route") == nil, "100 has no Contact or Record-Route")

local ringing = alice:expect(180)
check(ringing.reason == "Ringing Loudly", "reason")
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

func TestCancelAndAck(t *testing.T) {
	res, log := runLua(t, setup+`
local function invite(cseq)
  return alice:send([[
INVITE sip:bob@x SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
Max-Forwards: 70
From: <sip:alice@x>;tag={{tag}}
To: <sip:bob@x>
Call-ID: {{call_id}}
CSeq: {{cseq}} INVITE
Contact: <sip:alice@{{local_ip}}:{{local_port}}>
]], { cseq = cseq })
end

-- CANCEL, then the ACK of the 487: both in the INVITE transaction.
local sent = invite(5)
local inv = bob:expect("INVITE")
bob:reply(inv, 180)
alice:expect(180)
alice:cancel(sent, { headers = "Reason: Q.850;cause=16" })
local cancel = bob:expect("CANCEL")
check(cancel:branch() == inv:branch(), "CANCEL reuses the INVITE's branch")
check(cancel:header("To") == inv:header("To") and cancel.uri == inv.uri, "CANCEL has the INVITE's To and Request-URI")
check(cancel:header("CSeq") == "5 CANCEL", "CSeq " .. cancel:header("CSeq"))
check(cancel:header("Reason") == "Q.850;cause=16", "headers option")
bob:reply(cancel, 200)
bob:reply(inv, 487)
alice:expect { 200, method = "CANCEL" }
local terminated = alice:expect { 487, method = "INVITE" }

local ok, err = pcall(alice.ack, alice, sent, inv)
check(not ok and string.find(err, "want a final response"), "ack of a request: " .. tostring(err))
alice:ack(sent, terminated)
local ack = bob:expect("ACK")
check(ack:branch() == inv:branch(), "the ACK of a 487 reuses the INVITE's branch")
check(ack.to_tag == bob.tag and ack.uri == inv.uri, "the ACK of a 487 has its To and the INVITE's Request-URI")
check(ack:header("CSeq") == "5 ACK", "CSeq " .. ack:header("CSeq"))

-- The ACK of a 200 is in the dialog: to the Contact, with a new branch,
-- here carrying the answer to an offer in the 200.
alice:new_call()
sent = invite(1)
inv = bob:expect("INVITE")
bob:reply(inv, 200, { sdp = "v=0\nc=IN IP4 {{local_ip}}\nm=audio {{rtp_port}} RTP/AVP 0" })
local answered = alice:expect { 200, method = "INVITE" }
alice:ack(sent, answered, { sdp = "v=0\nc=IN IP4 {{local_ip}}\nm=audio {{rtp_port}} RTP/AVP 0" })
ack = bob:expect("ACK")
check(ack:branch() ~= inv:branch(), "the ACK of a 200 has a new branch")
check(ack.uri == answered:contact_uri(), "the ACK of a 200 goes to its Contact")
check(ack.sdp ~= nil and ack.sdp.media[1].port == alice.rtp_port, "sdp option")
`)
	wantStatus(t, res, log, Pass)
}

func TestRenderEditSend(t *testing.T) {
	res, log := runLua(t, setup+`
local m = alice:render [[
MESSAGE sip:bob@x SIP/2.0
Call-ID: {{call_id}}
CSeq: 1 MESSAGE
User-Agent: x
]]
m:set("X-A", "1")
m:remove("User-Agent")
local s = sdp.parse("v=0\r\nc=IN IP4 1.2.3.4\r\nm=audio 4000 RTP/AVP 8\r\n")
s:set("c", "IN IP4 5.6.7.8")
m.sdp = s
alice:send(m)
local got = bob:expect("MESSAGE")
check(got:header("X-A") == "1" and got:header("User-Agent") == nil, "edits")
check(got.sdp:get("c") == "IN IP4 5.6.7.8", "sdp")
check(tonumber(got:header("Content-Length")) == #got.body, "Content-Length follows edits")

local copy = got.sdp
copy:set("c", "IN IP4 9.9.9.9")
check(got.sdp:get("c") == "IN IP4 5.6.7.8", "m.sdp is a copy")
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
check(tostring(s) == "v=0\r\nm=audio 4000 RTP/AVP 0 101\r\na=ptime:20\r\nc=IN IP4 192.0.2.9\r\na=x-test:1\r\n", "media edits:\n" .. tostring(s))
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

	res, log = runLua(t, setup+`bob:expect { "INVITE", timeout = 50 }`)
	wantStatus(t, res, log, Fail)
	if res.Failures[0].Msg != "expect INVITE: timeout after 50 ms" || !strings.HasSuffix(res.Failures[0].Where, ":5") {
		t.Errorf("failure %+v", res.Failures[0])
	}

	res, log = runLua(t, `local x = nil; x.y = 1`)
	wantStatus(t, res, log, Error)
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
check_header(m, "Reason")
check_header(m, "Call-ID", "abc")
check_header(m, "Contact", "sip:b@")
check_header_match(m, "Reason", "cause=1[67]")
check_no_header(m, "X-Internal")
check_body(m)
check_body(m, "a=sendonly")
check_no_body(m, "a=recvonly")

check_header(m, "X-Missing")
check_header(m, "Reason", "cause=16")
check_header_match(m, "Contact", "^<sip:c@")
check_no_header(m, "i")
check_body(m, "a=send")
check_no_body(m)
check_no_body(m, "a=sendonly")
check_body(alice:render("BYE sip:bob@x SIP/2.0\nCall-ID: 1\n"))
log("still running")
`)
	wantStatus(t, res, log, Fail)
	want := []string{
		`INVITE sip:bob@x: no X-Missing header`,
		`INVITE sip:bob@x: Reason "Q.850;cause=17" does not contain "cause=16"`,
		`INVITE sip:bob@x: Contact "<sip:a@192.0.2.1>", "<sip:b@192.0.2.1>" does not match "^<sip:c@"`,
		`INVITE sip:bob@x: unexpected i header "abc"`,
		`INVITE sip:bob@x: no body line "a=send"`,
		`INVITE sip:bob@x: unexpected body (application/sdp, 17 bytes)`,
		`INVITE sip:bob@x: unexpected body line "a=sendonly"`,
		`BYE sip:bob@x: no body`,
	}
	var got []string
	for _, f := range res.Failures {
		got = append(got, f.Msg)
	}
	if !slices.Equal(got, want) {
		t.Errorf("failures:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !strings.HasSuffix(res.Failures[0].Where, ":26") || !strings.Contains(log, "still running") {
		t.Errorf("the first failure is at %s, and the checks must not stop the file:\n%s", res.Failures[0].Where, log)
	}

	res, log = runLua(t, setup+`check_header_match(alice:render("BYE sip:bob@x SIP/2.0\n"), "Via", "[")`)
	wantStatus(t, res, log, Error)
	if !strings.Contains(res.Err, `check_header_match: pattern "["`) {
		t.Errorf("error %q", res.Err)
	}
}

func TestExpectNone(t *testing.T) {
	res, log := runLua(t, setup+`
bob:expect_none(50)
alice:send [[
MESSAGE sip:bob@{{remote_ip}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
From: <sip:alice@{{local_ip}}>;tag={{tag}}
To: <sip:bob@{{remote_ip}}>
Call-ID: {{call_id}}
CSeq: 1 MESSAGE
]]
bob:expect_none(1000)
log("not reached")
`)
	wantStatus(t, res, log, Fail)
	if len(res.Failures) != 1 || res.Failures[0].Msg != "expect_none: unexpected MESSAGE sip:bob@127.0.0.1 within 1000 ms" || !strings.HasSuffix(res.Failures[0].Where, ":15") {
		t.Errorf("failures %+v", res.Failures)
	}
	if strings.Contains(log, "not reached") {
		t.Error("expect_none must stop the file")
	}
}

func TestExpectAlternatives(t *testing.T) {
	res, log := runLua(t, setup+`
alice:send [[
MESSAGE sip:bob@{{remote_ip}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
From: <sip:alice@{{local_ip}}>;tag={{tag}}
To: <sip:bob@{{remote_ip}}>
Call-ID: {{call_id}}
CSeq: 1 MESSAGE
]]
local m = bob:expect { "BYE", "MESSAGE" }
bob:reply(m, 202)
local r = alice:expect { "BYE", 200, 202, method = "MESSAGE" }
check(r.status == 202, "got " .. r.status)
`)
	wantStatus(t, res, log, Pass)

	for code, want := range map[string]string{
		`bob:expect {}`:            "expect a method",
		`bob:expect { 200, true }`: "expect a method",
	} {
		res, log := runLua(t, setup+code)
		wantStatus(t, res, log, Error)
		if !strings.Contains(res.Err, want) {
			t.Errorf("%s: error %q, want %q", code, res.Err, want)
		}
	}
}

// TestHangup checks that a file that does not pass ends the calls it left
// up, and that a file that passes leaves them. Both sides of the call are
// UAs of the file, so each answers the other at once.
func TestHangup(t *testing.T) {
	const invite = setup + `
alice:send [[
INVITE sip:bob@{{remote_ip}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
From: <sip:alice@{{local_ip}}>;tag={{tag}}
To: <sip:bob@{{remote_ip}}>
Call-ID: {{call_id}}
CSeq: 1 INVITE
Contact: <sip:alice@{{local_ip}}:{{local_port}}>
]]
local inv = bob:expect("INVITE")
`
	for _, c := range []struct {
		name, code string
		want       Status
		lines      []string
	}{
		{"answered", `bob:reply(inv, 200)
fail("stop")`, Fail, []string{"ending the calls left up", "ACK sip:", "BYE sip:", "200 OK (BYE)"}},
		{"ringing", `bob:reply(inv, 180)
alice:expect { 200, skip = { 180 }, timeout = 50 }`, Fail, []string{"ending the calls left up", "487 Request Terminated (INVITE)", "ACK sip:"}},
		{"script error", `local x = nil; x.y = 1`, Error, []string{"ending the calls left up"}},
		{"passed", `bob:reply(inv, 200)`, Pass, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, log := runLua(t, invite+c.code)
			wantStatus(t, res, log, c.want)
			for _, line := range c.lines {
				if !strings.Contains(log, line) {
					t.Errorf("log has no %q:\n%s", line, log)
				}
			}
			if c.lines == nil && strings.Contains(log, "ending the calls") {
				t.Errorf("a file that passes leaves its calls:\n%s", log)
			}
			if res.Duration >= time.Second {
				t.Errorf("took %v: a UA waited for the deadline\n%s", res.Duration, log)
			}
		})
	}
}

// TestHangupWhenInterrupted cancels the run while a call is up, as Ctrl-C
// does, and checks that the call is ended. --timeout cancels the same way.
func TestHangupWhenInterrupted(t *testing.T) {
	const code = setup + `
alice:send [[
INVITE sip:bob@{{remote_ip}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
From: <sip:alice@{{local_ip}}>;tag={{tag}}
To: <sip:bob@{{remote_ip}}>
Call-ID: {{call_id}}
CSeq: 1 INVITE
Contact: <sip:alice@{{local_ip}}:{{local_port}}>
]]
bob:reply(bob:expect("INVITE"), 200)
alice:expect(200)
sleep(10000)
`
	file := filepath.Join(t.TempDir(), "test.lua")
	if err := os.WriteFile(file, []byte(code), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	time.AfterFunc(300*time.Millisecond, cancel)
	var log bytes.Buffer
	res := New(Options{Log: &log, NewID: counterIDs()}).Run(ctx, file)
	wantStatus(t, res, log.String(), Error)
	for _, line := range []string{"ending the calls left up", "ACK sip:", "BYE sip:", "200 OK (BYE)"} {
		if !strings.Contains(log.String(), line) {
			t.Errorf("log has no %q:\n%s", line, log.String())
		}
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
	r := New(Options{Log: &log, NewID: counterIDs()})
	for _, file := range files {
		wantStatus(t, r.Run(t.Context(), file), log.String(), Pass)
	}
	if !strings.Contains(log.String(), "INVITE sip:bob@127.0.0.1 (stray: not part of this test)") {
		t.Errorf("the second file must log the INVITE as stray:\n%s", log.String())
	}
}

// runWithRegistrar runs registrar (a script) in the background, then
// client; both get vars.reg, the registrar's address. It returns the
// client's result and both logs.
func runWithRegistrar(t *testing.T, registrar, client string) (Result, string) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	addr := conn.LocalAddr().String()
	conn.Close()
	vars := map[string]string{"reg": addr}

	dir := t.TempDir()
	files := map[string]string{"registrar": registrar, "client": client}
	for name, code := range files {
		files[name] = filepath.Join(dir, name+".lua")
		if err := os.WriteFile(files[name], []byte(code), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var regLog, clientLog bytes.Buffer // read once both runs are over
	done := make(chan struct{})
	go func() {
		New(Options{Vars: vars, Log: &regLog}).Run(t.Context(), files["registrar"])
		close(done)
	}()
	time.Sleep(200 * time.Millisecond) // the registrar binds first
	res := New(Options{Vars: vars, Log: &clientLog, NewID: counterIDs()}).Run(t.Context(), files["client"])
	<-done
	return res, clientLog.String() + "registrar:\n" + regLog.String()
}

func TestRegister(t *testing.T) {
	const registrar = `local registrar = ua { name = "registrar", bind = vars.reg }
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
check_header(reg, "Authorization", 'username="1001", realm="lab", nonce="n1", uri="sip:127.0.0.1"')
check_header(reg, "Contact", "<sip:1001@127.0.0.1:")
check_header(reg, "Expires", "3600")
registrar:reply(reg, 200, { headers = { Contact = reg:header("Contact") .. ";expires=3600" } })
local unreg = registrar:expect("REGISTER")
check(unreg.cseq == 3 and unreg.call_id == first.call_id, "the unregister continues the registration")
check_header(unreg, "Expires", "0")
registrar:reply(unreg, 200)
`, `local bob = ua { name = "bob", remote = vars.reg }
local ok = bob:register { user = "1001", password = "secret" }
check(ok:param("Contact", "expires") == "3600", "the binding is not kept")
bob:register { user = "1001", password = "secret", expires = 0 }
`, Pass, ""},
		{"no challenge", registrar + `registrar:reply(registrar:expect("REGISTER"), 200)
`, `local bob = ua { name = "bob", remote = vars.reg }
bob:register { user = "1001", domain = "lab.example" }
`, Pass, ""},
		{"forbidden", registrar + `registrar:reply(registrar:expect("REGISTER"), 403)
`, `local bob = ua { name = "bob", remote = vars.reg }
bob:register { user = "1001" }
`, Fail, "register: expect 200 or 401 or 407 (REGISTER): unexpected 403 Forbidden (REGISTER)"},
		{"no password", registrar + `local first = registrar:expect("REGISTER")
` + challenge, `local bob = ua { name = "bob", remote = vars.reg }
bob:register { user = "1001" }
`, Error, "register: 401 Unauthorized (REGISTER) asks for credentials, and register{} has no password"},
		{"refused", registrar + `local first = registrar:expect("REGISTER")
` + challenge + `first = registrar:expect("REGISTER")
` + challenge, `local bob = ua { name = "bob", remote = vars.reg }
bob:register { user = "1001", password = "wrong" }
`, Fail, "register: 401 Unauthorized (REGISTER) refused the credentials of 1001"},
	} {
		t.Run(c.name, func(t *testing.T) {
			res, log := runWithRegistrar(t, c.registrar, c.client)
			wantStatus(t, res, log, c.want)
			got := res.Err
			if len(res.Failures) > 0 {
				got = res.Failures[0].Msg
			}
			if !strings.Contains(got, c.msg) {
				t.Errorf("got %q, want %q\n%s", got, c.msg, log)
			}
			if c.want == Pass && strings.Contains(log, "FAIL") {
				t.Errorf("the registrar failed:\n%s", log)
			}
		})
	}
}

// TestDTMF checks a.rtp:dtmf: it returns once the last digit is sent, and
// refuses an SDP without telephone-event.
func TestDTMF(t *testing.T) {
	const offer = setup + `
local function offer(formats, rtpmap)
  return sdp.parse("v=0\no=- 1 1 IN IP4 127.0.0.1\ns=-\nc=IN IP4 127.0.0.1\nt=0 0\n" ..
                   "m=audio " .. bob.rtp_port .. " RTP/AVP " .. formats .. "\n" .. rtpmap)
end
`
	res, log := runLua(t, offer+`
alice.rtp:start { to = offer("0 101", "a=rtpmap:101 telephone-event/8000\n") }
alice.rtp:dtmf("12", { duration = 40, pause = 200 })
alice.rtp:stop()
sleep(50)
check(bob.rtp:stats().received >= 8, "bob got " .. bob.rtp:stats().received .. " packets")
`)
	wantStatus(t, res, log, Pass)
	if res.Duration < 280*time.Millisecond {
		t.Errorf("took %v: dtmf returns once the digits are sent (2 x 40 ms, a 200 ms pause)", res.Duration)
	}

	for code, want := range map[string]string{
		`alice.rtp:start { to = offer("0", "") }
alice.rtp:dtmf("1")`: "rtp:dtmf: the SDP has no telephone-event",
		`alice.rtp:start { to = offer("0 101", "a=rtpmap:101 telephone-event/8000\n") }
alice.rtp:dtmf("1x")`: `rtp:dtmf: 'x' is not a DTMF digit`,
	} {
		res, log := runLua(t, offer+code)
		wantStatus(t, res, log, Error)
		if !strings.Contains(res.Err, want) {
			t.Errorf("error %q, want %q", res.Err, want)
		}
	}
}

func TestRTPStartUsesExplicitCodec(t *testing.T) {
	const script = setup + `
local target = sdp.parse("v=0\no=- 1 1 IN IP4 127.0.0.1\ns=-\nc=IN IP4 127.0.0.1\nt=0 0\nm=audio " ..
  bob.rtp_port .. " RTP/AVP 0 8\n")
alice.rtp:start { to = target, codec = "0" }
sleep(80)
alice.rtp:stop()
`
	var payloadTypes []byte
	var payloadTypesMu sync.Mutex
	var log bytes.Buffer
	file := filepath.Join(t.TempDir(), "rtp.lua")
	if err := os.WriteFile(file, []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	res := New(Options{Log: &log, Tap: func(_ time.Time, _, _ netip.AddrPort, packet []byte) {
		if len(packet) >= 12 && packet[0]>>6 == 2 {
			payloadTypesMu.Lock()
			payloadTypes = append(payloadTypes, packet[1]&0x7f)
			payloadTypesMu.Unlock()
		}
	}}).Run(t.Context(), file)
	wantStatus(t, res, log.String(), Pass)
	payloadTypesMu.Lock()
	defer payloadTypesMu.Unlock()
	if len(payloadTypes) == 0 {
		t.Fatal("no RTP packets were captured")
	}
	for _, pt := range payloadTypes {
		if pt != 0 {
			t.Errorf("RTP payload type %d, want negotiated PCMU (0)", pt)
		}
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

func TestRawSend(t *testing.T) {
	res, log := runLua(t, setup+`
local m = alice:send("NOT SIP AT ALL\n", nil, { raw = true })
check(m == nil, "a raw send that is not SIP returns nil")
sleep(100)
`)
	wantStatus(t, res, log, Pass)
	if !strings.Contains(log, "WARN datagram is not valid SIP") {
		t.Errorf("bob must log the invalid datagram:\n%s", log)
	}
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

func TestInterrupt(t *testing.T) {
	file := filepath.Join(t.TempDir(), "slow.lua")
	os.WriteFile(file, []byte(`sleep(10000)`), 0o644)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	res := New(Options{}).Run(ctx, file)
	if res.Status != Error || res.Err != "interrupted" || time.Since(start) > 2*time.Second {
		t.Errorf("got %+v after %s", res, time.Since(start))
	}
}

func TestMissingFile(t *testing.T) {
	res := New(Options{}).Run(t.Context(), "does-not-exist.lua")
	if res.Status != Error || res.Err != "open does-not-exist.lua: no such file or directory" {
		t.Errorf("got %+v", res)
	}
}
