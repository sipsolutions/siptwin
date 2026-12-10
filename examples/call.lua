-- Alice calls bob directly, with no SUT in between: siptwin's self-test.
--
-- To put a SUT in between, keep both agents in this file: give alice
-- remote = vars.sut, and bob a fixed bind such as ":5070" that the SUT
-- routes the call to. Then run: siptwin run -v sut=10.0.0.2:5060 call.lua

local bob   = agent { name = "bob",   bind = "127.0.0.1:0" }
local alice = agent { name = "alice", bind = "127.0.0.1:0",
                      remote = bob.local_ip .. ":" .. bob.local_port }

local invite = alice:send [[
INVITE sip:bob@{{remote_ip}}:{{remote_port}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
Max-Forwards: 70
From: <sip:alice@{{local_ip}}>;tag={{tag}}
To: <sip:bob@{{remote_ip}}>
Call-ID: {{call_id}}
CSeq: 1 INVITE
Contact: <sip:alice@{{local_ip}}:{{local_port}}>
X-Test-Id: call-1
Content-Type: application/sdp

v=0
o=- 1 1 IN IP4 {{local_ip}}
s=-
c=IN IP4 {{local_ip}}
t=0 0
m=audio {{rtp_port}} RTP/AVP 0 8
]]

-- bob copies request values into his reply and edits the SDP
local inv = bob:expect("INVITE")
bob:reply(inv, 180)

local ans = sdp.answer(inv.sdp, { ip = bob.local_ip, port = bob.rtp_port })
ans.media[1]:set_attr("ptime", "20")
ans:add("a=x-test:" .. inv:header("X-Test-Id"))

bob:reply(inv, 200, {
  sdp     = ans,
  headers = {
    ["X-Echo-From"] = inv.from_user,
    ["X-Orig-Via"]  = inv:header("Via"),
  },
})

-- ok is a global: templates see globals and the vars table, not locals.
ok = alice:expect { 200, method = "INVITE", skip = { 180 } }
check(ok:header("X-Echo-From") == "alice", "X-Echo-From not copied")

-- ack() builds the ACK from the INVITE and the 200 (RFC 3261): to the
-- 200's Contact, through its route set, with a new branch.
alice:ack(invite, ok)
bob:expect("ACK")

alice.rtp:start { to = ok.sdp,  send = "silence" }
bob.rtp:start   { to = inv.sdp, send = "echo" }
sleep(2000)

alice.rtp:stop()
alice:send [[
BYE {{ok:contact_uri()}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
Max-Forwards: 70
{{ok:route_set()}}
From: <sip:alice@{{local_ip}}>;tag={{tag}}
To: {{ok:header("To")}}
Call-ID: {{call_id}}
CSeq: 2 BYE
]]
local bye = bob:expect("BYE")
bob.rtp:stop()
bob:reply(bye, 200)
alice:expect { 200, method = "BYE" }

check(alice.rtp:stats().received > 50, "alice got no echoed media")
