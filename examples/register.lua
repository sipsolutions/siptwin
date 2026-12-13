-- Alice registers with a registrar played by siptwin, which asks her to
-- authenticate. She answers its OPTIONS ping, then unregisters with
-- Expires: 0.
--
-- Shows non-INVITE transactions, digest auth (render, authorize, send),
-- header checks and parameters, and auto_options: an agent answers
-- out-of-dialog OPTIONS on its own (turn it off with auto_options = false
-- to expect them in the script).
--
-- Against a real registrar, alice:register { user = "alice", password = ... }
-- does the REGISTER, the challenge and the 200 in one call. It cannot be
-- used here, because the registrar runs in the same script.

local registrar = agent { name = "registrar", bind = "127.0.0.1:0" }
local alice     = agent { name = "alice",     bind = "127.0.0.1:0",
                          remote = registrar.local_ip .. ":" .. registrar.local_port }

local register_tpl = [[
REGISTER sip:{{remote_ip}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
Max-Forwards: 70
From: <sip:alice@{{remote_ip}}>;tag={{tag}}
To: <sip:alice@{{remote_ip}}>
Call-ID: {{call_id}}
CSeq: {{cseq}} REGISTER
Contact: <sip:alice@{{local_ip}}:{{local_port}}>
Expires: {{expires}}
]]

alice:send(register_tpl, { cseq = 1, expires = 60 })

-- the registrar asks for credentials
local first = registrar:expect("REGISTER")
check_no_header(first, "Authorization")
registrar:reply(first, 401, { headers = {
  ["WWW-Authenticate"] = 'Digest realm="example.com", nonce="n1", algorithm=MD5, qop="auth"',
} })
local challenge = alice:expect { 401, method = "REGISTER" }

-- alice sends the REGISTER again, with the next CSeq and her credentials
local again = alice:render(register_tpl, { cseq = 2, expires = 60 })
again:authorize(challenge, "alice", "secret")
alice:send(again)

local reg = registrar:expect("REGISTER")
check_header(reg, "Authorization", 'username="alice"')
check_header(reg, "Authorization", 'nonce="n1"')
check(reg:header("Expires") == "60", "alice did not ask for 60 s")
-- the registrar answers with the binding it keeps
registrar:reply(reg, 200, { headers = { Contact = reg:header("Contact") .. ";expires=60" } })

local ok = alice:expect { 200, method = "REGISTER" }
check(ok:param("Contact", "expires") == "60", "the binding is not kept for 60 s")

-- the registrar pings alice's Contact; alice's agent answers by itself
registrar:send([[
OPTIONS {{reg:contact_uri()}} SIP/2.0
Via: SIP/2.0/UDP {{local_ip}}:{{local_port}};branch={{branch}}
Max-Forwards: 70
From: <sip:ping@{{local_ip}}>;tag={{tag}}
To: <sip:alice@{{local_ip}}>
Call-ID: {{call_id}}
CSeq: 1 OPTIONS
]], { reg = reg }, { to = reg.src })
registrar:expect { 200, method = "OPTIONS" }

-- unregister: same Call-ID, next CSeq
alice:send(register_tpl, { cseq = 3, expires = 0 })
local unreg = registrar:expect("REGISTER")
check(unreg.cseq == 3 and unreg.call_id == reg.call_id, "the unregister must continue the registration")
check(unreg:header("Expires") == "0", "not an unregister")
registrar:reply(unreg, 200)
alice:expect { 200, method = "REGISTER" }
