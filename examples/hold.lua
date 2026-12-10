-- Alice puts bob on hold with a re-INVITE: her new offer is a=sendonly,
-- and bob's answer must be a=recvonly.
--
-- Shows a request inside the dialog (Contact, route set, To tag, next
-- CSeq) and render, edit, send: the re-INVITE gets an edited copy of the
-- first offer.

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
Content-Type: application/sdp

v=0
o=- 1 1 IN IP4 {{local_ip}}
s=-
c=IN IP4 {{local_ip}}
t=0 0
m=audio {{rtp_port}} RTP/AVP 0
]]

local inv = bob:expect("INVITE")
bob:reply(inv, 200, { sdp = sdp.answer(inv.sdp, { ip = bob.local_ip, port = bob.rtp_port }) })
local ok = alice:expect { 200, method = "INVITE" }
alice:ack(invite, ok)
bob:expect("ACK")
sleep(500)

-- the hold offer: the first offer with the next o= version and a=sendonly
local hold = invite.sdp
hold:set("o", "- 1 2 IN IP4 " .. alice.local_ip)
hold.media[1]:set_attr("sendonly")

local reinvite = alice:render([[
INVITE {{ok:contact_uri()}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
Max-Forwards: 70
{{ok:route_set()}}
From: <sip:alice@{{local_ip}}>;tag={{tag}}
To: {{ok:header("To")}}
Call-ID: {{call_id}}
CSeq: 2 INVITE
Contact: <sip:alice@{{local_ip}}:{{local_port}}>
]], { ok = ok })
reinvite.sdp = hold
reinvite = alice:send(reinvite)

local reinv = bob:expect("INVITE")
check(reinv.to_tag == bob.tag, "the re-INVITE is not in bob's dialog")
check(reinv.body:find("a=sendonly", 1, true), "the re-INVITE does not put bob on hold")
bob:reply(reinv, 200, { sdp = sdp.answer(reinv.sdp, { ip = bob.local_ip, port = bob.rtp_port }) })

local held = alice:expect { 200, method = "INVITE" }
check(held.body:find("a=recvonly", 1, true), "bob's answer to the hold is not a=recvonly")
alice:ack(reinvite, held)
bob:expect("ACK")
sleep(500)

alice:send([[
BYE {{ok:contact_uri()}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
Max-Forwards: 70
{{ok:route_set()}}
From: <sip:alice@{{local_ip}}>;tag={{tag}}
To: {{ok:header("To")}}
Call-ID: {{call_id}}
CSeq: 3 BYE
]], { ok = ok })
bob:reply(bob:expect("BYE"), 200)
alice:expect { 200, method = "BYE" }
