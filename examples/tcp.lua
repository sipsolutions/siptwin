-- A call over TCP, then each side's own connection: alice calls bob on the
-- connection she opens, and bob hangs up on one he opens to her Contact, as
-- a SUT may do.
--
-- Templates name the transport themselves, in Via and Contact. What siptwin
-- builds, such as reply() and bye(), follows the UA's transport.

local bob   = ua { name = "bob",   transport = "tcp", bind = "127.0.0.1:0" }
local alice = ua { name = "alice", transport = "tcp", bind = "127.0.0.1:0",
                   remote = bob.local_ip .. ":" .. bob.local_port }

local invite = alice:send [[
INVITE sip:bob@{{remote_ip}}:{{remote_port}};transport=tcp SIP/2.0
Via: SIP/2.0/TCP {{local_ip}}:{{local_port}};branch={{branch}}
Max-Forwards: 70
From: <sip:alice@{{local_ip}}>;tag={{tag}}
To: <sip:bob@{{remote_ip}}>
Call-ID: {{call_id}}
CSeq: 1 INVITE
Contact: <sip:alice@{{local_ip}}:{{local_port}};transport=tcp>
]]

local inv = bob:expect("INVITE")
bob:reply(inv, 180)
bob:reply(inv, 200)
local ok = alice:expect { 200, method = "INVITE", skip = { 180 } }
check_header(ok, "Contact", ";transport=tcp")
alice:ack(invite, ok)
bob:expect("ACK")

-- The response to the BYE goes back on bob's connection.
bob:bye(inv, { to = alice.local_ip .. ":" .. alice.local_port })
local bye = alice:expect("BYE")
check(bye.src ~= ok.src, "the BYE came on alice's connection")
alice:reply(bye, 200)
bob:expect { 200, method = "BYE" }
