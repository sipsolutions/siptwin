-- A late offer: alice's INVITE has no SDP, bob offers in the 200 OK and
-- alice answers in the ACK. Then bob, the callee, hangs up.
--
-- Shows the sdp option of reply and ack, and a request sent by the
-- answering side: bob has no remote, so his BYE goes to inv.src.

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
]]

local inv = bob:expect("INVITE")
check(inv.sdp == nil, "a late offer INVITE has no SDP")

-- the offer is a template, rendered with bob's values
bob:reply(inv, 200, { sdp = [[
v=0
o=- 7 7 IN IP4 {{local_ip}}
s=-
c=IN IP4 {{local_ip}}
t=0 0
m=audio {{rtp_port}} RTP/AVP 0 8 101
a=rtpmap:101 telephone-event/8000
a=fmtp:101 0-15
]] })

local ok = alice:expect { 200, method = "INVITE" }
local answer = sdp.answer(ok.sdp, { ip = alice.local_ip, port = alice.rtp_port })
alice:ack(invite, ok, { sdp = answer })

local ack = bob:expect("ACK")
check(ack.sdp ~= nil, "the ACK carries no answer")

alice.rtp:start { to = ok.sdp,  send = "tone" }
bob.rtp:start   { to = ack.sdp, send = "echo" }
sleep(1000)

-- bob's BYE: From and To swapped, to alice's Contact, with the call's
-- Call-ID (bob's own call_id is for calls bob starts)
bob.rtp:stop()
bob:send([[
BYE {{inv:contact_uri()}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
Max-Forwards: 70
From: {{inv:header("To")}};tag={{tag}}
To: {{inv:header("From")}}
Call-ID: {{inv.call_id}}
CSeq: 1 BYE
]], { inv = inv }, { to = inv.src })

local bye = alice:expect("BYE")
alice.rtp:stop()
alice:reply(bye, 200)
bob:expect { 200, method = "BYE" }

check(alice.rtp:stats().received > 20, "alice got no echoed media")
