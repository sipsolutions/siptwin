-- Bob redirects the call to carol with a 302. Alice acknowledges it and
-- calls the 302's Contact: same Call-ID and From tag, next CSeq.
--
-- Shows ack() of a 3xx, values in the vars table of send, and the to
-- option, which sends somewhere else than the agent's remote.

local bob   = agent { name = "bob",   bind = "127.0.0.1:0" }
local carol = agent { name = "carol", bind = "127.0.0.1:0" }
local alice = agent { name = "alice", bind = "127.0.0.1:0",
                      remote = bob.local_ip .. ":" .. bob.local_port }

-- sent twice: {{target}} and {{cseq}} come from the vars table of send
local invite_tpl = [[
INVITE {{target}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
Max-Forwards: 70
From: <sip:alice@{{local_ip}}>;tag={{tag}}
To: <sip:bob@{{remote_ip}}>
Call-ID: {{call_id}}
CSeq: {{cseq}} INVITE
Contact: <sip:alice@{{local_ip}}:{{local_port}}>
Content-Type: application/sdp

v=0
o=- 1 1 IN IP4 {{local_ip}}
s=-
c=IN IP4 {{local_ip}}
t=0 0
m=audio {{rtp_port}} RTP/AVP 0 8
]]

local first = alice:send(invite_tpl, { target = "sip:bob@" .. bob.local_ip .. ":" .. bob.local_port, cseq = 1 })

local inv = bob:expect("INVITE")
bob:reply(inv, 302, {
  headers = { Contact = "<sip:carol@" .. carol.local_ip .. ":" .. carol.local_port .. ">" },
})

local moved = alice:expect { 302, method = "INVITE" }
alice:ack(first, moved)
bob:expect("ACK")

-- the new target comes from the 302; its ip:port is where to send
local target = moved:contact_uri()
local carol_addr = target:match("@([^;>]+)")
local second = alice:send(invite_tpl, { target = target, cseq = 2 }, { to = carol_addr })

local inv2 = carol:expect("INVITE")
check(inv2.uri == target, "carol was not called at the 302's Contact")
check(inv2.call_id == inv.call_id, "the new INVITE must keep the Call-ID")
carol:reply(inv2, 200, { sdp = sdp.answer(inv2.sdp, { ip = carol.local_ip, port = carol.rtp_port }) })

local ok = alice:expect { 200, method = "INVITE" }
alice:ack(second, ok, { to = carol_addr })
carol:expect("ACK")

alice:send([[
BYE {{ok:contact_uri()}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
Max-Forwards: 70
From: <sip:alice@{{local_ip}}>;tag={{tag}}
To: {{ok:header("To")}}
Call-ID: {{call_id}}
CSeq: 3 BYE
]], { ok = ok }, { to = carol_addr })

carol:reply(carol:expect("BYE"), 200)
alice:expect { 200, method = "BYE" }
