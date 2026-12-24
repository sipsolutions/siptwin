-- Injecting values. Alice's INVITE takes its numbers from vars and is
-- edited before it is sent; bob copies request values into his 183 and
-- rejects the call with a 486 of his own making.
--
--   siptwin run -v caller=+33100000001 -v callee=+33200000002 examples/inject.lua

local caller = vars.caller or "+33100000001"
local callee = vars.callee or "+33200000002"

local bob   = ua { name = "bob",   bind = "127.0.0.1:0" }
local alice = ua { name = "alice", bind = "127.0.0.1:0",
                   remote = bob.local_ip .. ":" .. bob.local_port }

-- render builds the message without sending it
local m = alice:render([[
INVITE sip:{{callee}}@{{remote_ip}}:{{remote_port}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
Max-Forwards: 70
From: "Alice" <sip:{{caller}}@{{local_ip}}>;tag={{tag}}
To: <sip:{{callee}}@{{remote_ip}}>
Call-ID: {{call_id}}
CSeq: 1 INVITE
Contact: <sip:{{caller}}@{{local_ip}}:{{local_port}}>
User-Agent: siptwin
Content-Type: application/sdp

v=0
o=- 1 1 IN IP4 {{local_ip}}
s=-
c=IN IP4 {{local_ip}}
t=0 0
m=audio {{rtp_port}} RTP/AVP 18 8 101
a=rtpmap:18 G729/8000
a=rtpmap:101 telephone-event/8000
a=fmtp:101 0-15
]], { caller = caller, callee = callee })

-- edit headers, and the SDP through a copy that is put back
m:add("P-Asserted-Identity", "<sip:" .. caller .. "@carrier.example>")
m:add("Diversion", "<sip:+33300000003@carrier.example>;reason=unconditional")
m:remove("User-Agent")
local offer = m.sdp
offer.media[1]:set_attr("ptime", "30")
m.sdp = offer
local invite = alice:send(m)

local inv = bob:expect("INVITE")
check(inv.to_user == callee, "wrong callee: " .. tostring(inv.to_user))
check_header(inv, "P-Asserted-Identity")
check_header(inv, "Diversion", "reason=unconditional")
check_no_header(inv, "User-Agent")
check_body(inv, "a=ptime:30")

-- request values go into the 183: a table of headers, and an SDP
-- attribute; sdp.answer picks PCMA, siptwin's default codec
local early = sdp.answer(inv.sdp, { ip = bob.local_ip, port = bob.rtp_port })
early:add("a=x-caller:" .. inv.from_user)
bob:reply(inv, 183, {
  sdp     = early,
  headers = {
    ["X-Caller"]            = inv.from_user,
    ["P-Asserted-Identity"] = "<sip:" .. inv.to_user .. "@pbx.example>",
  },
})

-- a 486 with its own reason phrase; headers as text keep their order
bob:reply(inv, 486, {
  reason  = "Busy Here (test)",
  headers = [[
Reason: Q.850;cause=17
Retry-After: 30
]],
})

local progress = alice:expect { 183, method = "INVITE" }
check_header(progress, "X-Caller", caller)
check_body(progress, "a=x-caller:" .. caller)
check_body(progress, "m=audio " .. bob.rtp_port .. " RTP/AVP 8 101")

local busy = alice:expect { 486, method = "INVITE" }
check(busy.reason == "Busy Here (test)", "wrong reason phrase: " .. tostring(busy.reason))
check_header(busy, "Reason", "cause=17")
alice:ack(invite, busy)
bob:expect("ACK")
