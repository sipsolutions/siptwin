-- Alice puts bob on hold with a re-INVITE: her new offer is a=sendonly,
-- and bob's answer must be a=recvonly.
--
-- Shows reinvite and bye, which build requests inside the dialog (Contact,
-- route set, tags, next CSeq): the re-INVITE gets an edited copy of the
-- first offer. Also check_body on the SDP lines.

local bob   = ua { name = "bob",   bind = "127.0.0.1:0" }
local alice = ua { name = "alice", bind = "127.0.0.1:0",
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
a=sendrecv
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

local reinvite = alice:reinvite(ok, { sdp = hold })

local reinv = bob:expect("INVITE")
check(reinv.to_tag == bob.tag, "the re-INVITE is not in bob's dialog")
check_body(reinv, "a=sendonly") -- the re-INVITE puts bob on hold
check_no_body(reinv, "a=sendrecv")
bob:reply(reinv, 200, { sdp = sdp.answer(reinv.sdp, { ip = bob.local_ip, port = bob.rtp_port }) })

local held = alice:expect { 200, method = "INVITE" }
check_body(held, "a=recvonly")
alice:ack(reinvite, held)
bob:expect("ACK")
sleep(500)

alice:bye(ok)
bob:reply(bob:expect("BYE"), 200)
alice:expect { 200, method = "BYE" }
