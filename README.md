# siptwin

A SIP functional test tool, like sipp, with scenarios written in Lua. `siptwin gen` writes a scenario from a capture of a real call.

It covers UDP and IPv4, one call per capture (1 or 2 legs), and simple G.711 RTP (silence, tone or echo).

## Build

Go 1.27 or later.

```
make build      # cmd/bin/siptwin
make examples   # run examples/*.lua
```

## Run

```
siptwin run [flags] file.lua...
  -v, --var key=value   set vars.key in the scenarios (repeatable)
      --pcap path       record all SIP and RTP traffic
      --verbose         log full messages
```

Files run one after another and each one reports PASS, FAIL or ERROR.
Exit code: 0 if all pass, 1 if one fails, 2 on a script error or a bad command line.

```
$ siptwin run -v sut=10.0.0.2:5060 uac.lua
12:00:01.120 uac  alice -> 10.0.0.2:5060  INVITE sip:bob@10.0.0.2 + SDP (PCMU,PCMA)
12:00:01.131 uac  alice <- 10.0.0.2:5060  100 Trying (INVITE) (skipped)
12:00:01.402 uac  alice <- 10.0.0.2:5060  200 OK (INVITE) + SDP (PCMU)
...
PASS  uac (6.31s)
1 passed, 0 failed, 0 error(s)
```

## Write a scenario

An agent is one SIP endpoint with its own UDP socket. To test a SUT, put the caller and the callee
in one file: alice sends to the SUT, and bob binds the address the SUT routes the call to.

```lua
local alice = agent { name = "alice", bind = ":5061", remote = vars.sut }
local bob   = agent { name = "bob",   bind = ":5070" }

local invite = alice:send [[
INVITE sip:bob@{{remote_ip}} SIP/2.0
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
bob:reply(inv, 180)
bob:reply(inv, 200, {
  sdp     = sdp.answer(inv.sdp, { ip = bob.local_ip, port = bob.rtp_port }),
  headers = { ["X-Caller"] = inv.from_user },
})

local ok = alice:expect { 200, method = "INVITE", skip = { 100, 180 } }
check(ok:header("X-Caller") == "alice", "X-Caller not copied")
alice:ack(invite, ok)
bob:expect("ACK")
```

Messages are templates. `{{ }}` holds a Lua expression, which sees the vars table passed to `send`, then the agent's values, then globals.
It does not see locals: pass them with `alice:send(tpl, { ok = ok })`.
Line endings and Content-Length are fixed when the message is sent.

Requests go to the agent's `remote`, and responses go back to where the request came from; `to = "ip:port"` overrides that.

[examples/](examples) has complete calls that run on 127.0.0.1: a basic call with RTP echo, CANCEL, a 302 redirect, a late offer,
hold, header and SDP injection, and REGISTER.


### API

| | |
|---|---|
| `agent{ name, bind?, remote?, rtp_port?, auto_options? }` | an endpoint; `bind` is `"ip:port"`, `":port"` or omitted; it answers OPTIONS pings unless `auto_options = false` |
| `a:send(tpl [, vars [, {raw, to}]])` | send a template or a message |
| `a:render(tpl [, vars])` | build a message to edit, then `a:send(m)` |
| `a:reply(req, code [, {reason, headers, remove, sdp, body, content_type}])` | answer a request |
| `a:cancel(invite [, opts])`, `a:ack(invite, resp [, opts])` | CANCEL and ACK built as RFC 3261 says |
| `a:expect("BYE")`, `a:expect(200)`, `a:expect{200, method=, skip=, timeout=}` | wait for a message; any other message fails the test |
| `a:expect_none(ms)` | fail if a message arrives within `ms` |
| `a:register{user, password, domain, expires, timeout, to}` | register with the SUT (or `to`), answering a 401/407; returns the 200; `expires = 0` unregisters |
| `a:new_call()` | a new Call-ID and tag |
| `a.name`, `a.local_ip`, `a.local_port`, `a.remote_ip`, `a.remote_port`, `a.rtp_port`, `a.call_id`, `a.tag` | agent values, also usable in templates, with `{{branch}}` |
| `m.status`, `m.reason`, `m.method`, `m.uri`, `m.call_id`, `m.cseq`, `m.cseq_method`, `m.from_user`, `m.from_tag`, `m.to_user`, `m.to_tag`, `m.src`, `m.body`, `m.sdp` | message fields |
| `m:header(name [, i])`, `m:headers(name)`, `m:copy(name)`, `m:param(name, p)`, `m:uri_param(name, p)` | header access |
| `m:contact_uri()`, `m:branch()`, `m:route_set()` | dialog values |
| `m:set(name, v)`, `m:add(name, v)`, `m:remove(name)`, `m.sdp = s`, `m.body = text` | editing |
| `m:authorize(challenge, user, password)` | add the digest credentials that answer a 401 or 407 |
| `sdp.parse(text)`, `sdp.answer(offer, {ip, port})`, `s:get/set/add`, `s.media[i]` | SDP |
| `md:get/set/add`, `md:set_attr(name [, value])`, `md:remove_attr(name)`, `md.port`, `md.kind` | one media section |
| `a.rtp:start{to = sdp, send = "silence"/"tone"/"echo"}`, `a.rtp:stop()`, `a.rtp:stats()` | RTP |
| `sleep(ms)`, `log(...)`, `check(cond, msg)`, `fail(msg)`, `vars` | helpers; `check` goes on, `fail` stops |
| `check_header(m, name [, text])`, `check_header_match(m, name, pattern)`, `check_no_header(m, name)` | the header is present, contains `text`, matches a Lua pattern, is absent |
| `check_body(m [, line])`, `check_no_body(m [, line])` | the message has a body (with this exact line), or has none (or not this line) |

`headers` is a table `{Name = value}`, or text with one header per line, which is a template and keeps its order.
Each header replaces any header of that name. All times are in milliseconds.

The `check_` helpers go on like `check`, and their failure shows the value found:

```lua
local inv = bob:expect("INVITE")
check_header(inv, "Reason", "cause=16")
-- FAIL  t  t.lua:2: INVITE sip:bob@10.0.0.3: Reason "Q.850;cause=17" does not contain "cause=16"
```

### Register first, answer challenges

```lua
local bob = agent { name = "bob", bind = ":5081", remote = vars.sut }
bob:register { user = "1001", password = vars.password }
```

`register` sends the REGISTER again with MD5 digest credentials when the SUT answers 401 or 407.
For other requests, answer the challenge yourself: ACK it, render the request again with the next CSeq,
call `m:authorize(challenge, user, password)` on it and send it ([examples/register.lua](examples/register.lua)).


## Generate a scenario from a capture

```
siptwin gen --sut 10.0.0.2 -o call.lua call.pcap
siptwin run -v sut=192.0.2.2:5060 -v a=192.0.2.9:5061 call.lua
```

`--sut` lists the SUT's addresses in the capture, as `ip:port`, or as `ip` for any port, separated by commas.
Every other endpoint that talks to the SUT becomes an agent (`alice`, then `bob`).
The scenario reproduces the capture's timing, and values taken from earlier messages (tags, Contact, route set) become references.
It checks the order of the messages, not their content: add `check_` lines where it matters. It ends with
`expect_none(500)` on each agent, so a message the SUT sends after the capture's last one fails the test.
A request that answers a 401/407 gets its credentials at run time: pass `-v password=...`.

The top of the generated file lists the `-v` names you can override: `a` and `b` for the agents' addresses, `sa` and `sb` for the SUT address
each one talks to, and `sut` for every SUT address.  If you pass the same `-v` to `gen`, they become the scenario's defaults.
