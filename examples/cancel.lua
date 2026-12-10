-- Alice calls bob and hangs up while it rings:
--   INVITE, 180, CANCEL, 200 (CANCEL), 487 (INVITE), ACK
--
-- cancel() and ack() build the CANCEL and the ACK from the INVITE, as
-- RFC 3261 says: the INVITE's branch and CSeq number, and in the ACK the
-- To tag of the 487.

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
m=audio {{rtp_port}} RTP/AVP 8
]]

local inv = bob:expect("INVITE")
bob:reply(inv, 180)
alice:expect { 180, method = "INVITE" }

-- alice gives up after one second of ringing; the options add headers
sleep(1000)
alice:cancel(invite, { headers = [[Reason: Q.850;cause=16;text="Normal call clearing"]] })

local cancel = bob:expect("CANCEL")
check(cancel:branch() == inv:branch(), "the CANCEL must have the INVITE's branch")
check(cancel:param("Reason", "cause") == "16", "the CANCEL has no Q.850 cause 16")
bob:reply(cancel, 200)
bob:reply(inv, 487)

alice:expect { 200, method = "CANCEL" }
local terminated = alice:expect { 487, method = "INVITE" }
alice:ack(invite, terminated)

local ack = bob:expect("ACK")
check(ack.to_tag == terminated.to_tag, "the ACK must have the To tag of the 487")
