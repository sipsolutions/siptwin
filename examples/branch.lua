-- Branching on the answer. expect takes a list of the messages that may
-- come, returns the first one that does, and the script follows its status.
--
-- Bob answers as vars.answer says: "ringing" (the default), "early" or
-- "busy". Alice's part handles all three, as it would facing a SUT:
--
--   siptwin run -v answer=early examples/branch.lua

local answer = vars.answer or "ringing"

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
m=audio {{rtp_port}} RTP/AVP 0 8
]]

local inv = bob:expect("INVITE")
local ans = sdp.answer(inv.sdp, { ip = bob.local_ip, port = bob.rtp_port })
if answer == "early" then
  bob:reply(inv, 183, { sdp = ans })
else
  bob:reply(inv, 180)
end

-- Bob sends one provisional response. A SUT may also send 100 Trying.
-- With a 183, both send early media before bob answers.
local progress = alice:expect { 180, 183, method = "INVITE", skip = { 100 } }
if progress.status == 183 then
  bob.rtp:start   { remote_sdp = inv.sdp,      send = "silence" }
  alice.rtp:start { remote_sdp = progress.sdp, send = "tone" }
  sleep(200)
  alice.rtp:stop()
  bob.rtp:stop()
  check(alice.rtp:stats().received > 0, "alice got no early media from bob")
end

if answer == "busy" then
  bob:reply(inv, 486)
else
  bob:reply(inv, 200, { sdp = ans })
end

local resp = alice:expect { 200, 486, method = "INVITE" }
alice:ack(invite, resp)
bob:expect("ACK")

if resp.status == 486 then
  log("bob is busy")
  return
end

alice:bye(resp)
bob:reply(bob:expect("BYE"), 200)
alice:expect { 200, method = "BYE" }
