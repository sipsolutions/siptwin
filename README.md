# siptwin - SIPp reinvented

siptwin is a sip protocol tester with scenarios written in Lua. It can also write a scenario file directly from a real call pcap.

It supports SIP over UDP and IPv4, one call per capture (with 1 or 2 legs), and G.711 RTP: silence, a tone, or an echo.


## Build

Compiles with Go 1.27 or later.

```
make build      # builds cmd/bin/siptwin
make examples   # runs examples/*.lua
```


## Run scenarios

```
siptwin run [flags] file.lua...
  -v, --var key=value   set vars.key in the scenarios (repeatable)
      --vars path       read vars from a file of key=value lines; -v wins over it
      --pcap path       record all SIP and RTP traffic to a pcap file
      --verbose         log full messages, not only their first line
      --timeout 10m     stop the run after this long (default: no limit)
```

The files run one after another, and each one ends with a result:

- **PASS**: every check passed.
- **FAIL**: a check, an expect or `fail()` failed.
- **ERROR**: the script is broken (a Lua error, a missing file), or the run was interrupted (Ctrl-C) or reached `--timeout`.

Ctrl-C and `--timeout` stop the file that runs, with ERROR `interrupted` or `run timeout`, and the files after it are counted as not run: `1 passed, 0 failed, 1 error(s), 2 not run`.

The exit code is 0 when all files pass, 1 when one fails, and 2 on an error, a file not run, or a bad command line.

When a file fails, has an error or is stopped (Ctrl-C, `--timeout`) while a call is still up, siptwin ends the call before the next file, so the SUT keeps no half-open call. It logs `ending the calls left up`, then sends a CANCEL for an INVITE that still rings, a 487 for an INVITE it received and never answered, and a BYE in an answered call. It also ACKs the final responses the script did not, and answers the SUT's BYE or CANCEL with 200, including one the script took but did not answer. It waits at most one second for the SUT's answers.

```
$ siptwin run -v sut=10.0.0.2:5060 uac.lua
12:00:01.120 uac  alice -> 10.0.0.2:5060  INVITE sip:bob@10.0.0.2 + SDP (PCMU,PCMA)
12:00:01.131 uac  alice <- 10.0.0.2:5060  100 Trying (INVITE) (skipped)
12:00:01.402 uac  alice <- 10.0.0.2:5060  200 OK (INVITE) + SDP (PCMU)
...
PASS  uac (6.31s)
1 passed, 0 failed, 0 error(s)
```

A vars file keeps the values of one setup together. Blank lines and lines that start with `#` are skipped:

```
$ cat dev1.vars
# dev1 lab
sut = 10.0.0.2:5060
password = secret
$ siptwin run --vars dev1.vars uac.lua
```


### Retransmissions

The UAs retransmit over UDP as RFC 3261 says, so one lost packet doesn't fail a test:

- **Requests:** a request other than ACK is sent again 500 ms later, then 1 s, 2 s, 4 s… apart, until its response comes. For an INVITE, any response stops the repeats and the interval keeps doubling. Other requests wait for a final response, and their interval stops at 4 s.
- **Final responses to an INVITE** are sent again 500 ms, 1 s, 2 s, then 4 s apart, until the ACK comes.
- **Copies from the SUT:** a copy of a request the UA answered gets the last response again, and a copy of a final response it ACKed gets the ACK again. Copies never reach the script, and are logged as `WARN retransmission of ...`.
- **Giving up:** after 32 s, the repeats stop; by then the script's `expect` has failed.

The log marks what is sent again with `(retransmission)`. `ua{ auto_retransmit = false }` turns all this off, to check the SUT's own retransmissions: the UA sends each message once, and the SUT's copies reach `expect` with `m.retransmission` set:

```lua
local ok = alice:expect { 200, skip = { 100, 180 } }
local again = alice:expect(200)          -- no ACK yet, so the SUT repeats its 200
check(again.retransmission and again.time - ok.time >= 450, "the SUT repeats its 200 after T1")
alice:ack(inv, again)
```


## Write a scenario

The system under test (SUT) is the SIP server you test. Each endpoint that talks to it is a *user-agent* (UA), with its own UDP socket.
A test usually puts both ends of a call in one file: alice calls through the SUT, and bob listens on the address the SUT relays the call to.

```lua
local alice = ua { name = "alice", bind = ":5061", remote = vars.sut }
local bob   = ua { name = "bob",   bind = ":5070" }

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

[examples/](examples) has complete calls that run on 127.0.0.1: a basic call with RTP echo, CANCEL, a 302 redirect, a late offer, hold, header and SDP injection, branching on the answer, and REGISTER.


### Templates

A message is written as a template: each `{{ expression }}` is replaced by the value of a Lua expression. The expression can use:

1. the table passed as the second argument of `send` or `render`;
2. the UA's values: `local_ip`, `local_port`, `remote_ip`, `remote_port`, `rtp_port`, `call_id`, `tag`, and `branch` (new for each message);
3. global variables.

It cannot see local variables: pass them in the table, as in `alice:send(tpl, { ok = ok })`.

You don't need to get line endings or Content-Length right: siptwin fixes them when it sends the message.


### Where messages go

A request goes to the UA's `remote`. A response goes back to the address its request came from. Use the option `to = "ip[:port]"` (port 5060 when omitted) to send elsewhere.


### Checks

`expect` waits for one of the messages you list, and any other message fails the test. Late messages that are not part of the test, such as those of an earlier file, are logged as stray and ignored.

`check(cond, msg)` and the `check_` helpers record a failure and go on; `fail(msg)` stops the file. The `check_` helpers show the value they found:

```lua
local inv = bob:expect("INVITE")
check_header(inv, "Reason", "cause=16")
-- FAIL  t  t.lua:2: INVITE sip:bob@10.0.0.3: Reason "Q.850;cause=17" does not contain "cause=16"
```


### Branch on the answer

List the messages that may come: `expect` returns the first one that does, and the script follows its status. [examples/branch.lua](examples/branch.lua) handles ringing, early media and busy:

```lua
local resp
repeat
  resp = alice:expect { 180, 183, 200, 486, method = "INVITE", skip = { 100 } }
  if resp.status == 183 then
    alice.rtp:start { to = resp.sdp }
  end
until resp.status >= 200
```


### Register, and answer challenges

```lua
local bob = ua { name = "bob", bind = ":5081", remote = vars.sut }
bob:register { user = "1001", password = vars.password }
```

When the SUT answers 401 or 407, `register` sends the REGISTER again with MD5 digest credentials.

For other requests, answer the challenge yourself, as [examples/register.lua](examples/register.lua) does: ACK the challenge, render the request again with the next CSeq, call `m:authorize(challenge, user, password)` on it, and send it.


## API reference

All times are in milliseconds.


### User-agents

| Call | What it does |
|---|---|
| `ua{ name, bind, remote, rtp_port, auto_options, auto_retransmit }` | Creates a SIP user-agent. Only `name` is required. `bind` is `"ip:port"`, `":port"` or `"ip"`; without it, the user-agent takes a free port. `remote` is the `"ip[:port]"` requests go to (port 5060 when omitted). The UA answers OPTIONS pings by itself unless `auto_options = false`, and handles retransmissions by itself unless `auto_retransmit = false` (see [Retransmissions](#retransmissions)). |
| `a.name`, `a.local_ip`, `a.local_port`, `a.remote_ip`, `a.remote_port`, `a.rtp_port`, `a.call_id`, `a.tag` | The UA's values, also usable in templates. |
| `a:new_call()` | Starts a new call: a new Call-ID and tag. |


### Sending

| Call | What it does |
|---|---|
| `a:send(tpl [, vars [, {raw, to}]])` | Sends a template or a message, and returns the message. With `raw = true`, line endings and Content-Length are sent as written. |
| `a:render(tpl [, vars [, {raw}]])` | Builds a message without sending it: edit it, then `a:send(m)`. |
| `a:reply(req, code [, opts])` | Answers a request. Options: `reason`, `headers`, `remove`, `sdp`, `body`, `content_type`. |
| `a:cancel(invite [, opts])`, `a:ack(invite, resp [, opts])` | Sends the CANCEL or ACK that RFC 3261 describes. Options: `headers`, `remove`, `sdp`, `body`, `content_type`, `to`. |
| `a:register{ user, password, domain, expires, timeout, headers, to }` | Registers, answering a 401 or 407, and returns the 200. `domain` defaults to the SUT's IP and `expires` to 3600; `expires = 0` unregisters. |

The `headers` option is a table `{Name = value}`, or text with one header per line. The text is a template and keeps your order. Each header replaces any header of the same name.


### Waiting

| Call | What it does |
|---|---|
| `a:expect("BYE")`, `a:expect(200)` | Waits for this request or response, and returns it. |
| `a:expect{ 200, method = "INVITE", skip = {100, 180}, timeout = 10000 }` | The same, with options: the method the response answers, the messages to let through, and the timeout (5000 by default). |
| `a:expect{ 200, 486, "BYE", method = "INVITE" }` | Waits for any of the messages listed, and returns the first that comes. `method` applies to the responses. |
| `a:expect_none(ms)` | Fails if a message arrives within `ms`. |


### Messages

| Call | What it does |
|---|---|
| `m.status`, `m.reason`, `m.method`, `m.uri`, `m.call_id`, `m.cseq`, `m.cseq_method`, `m.from_user`, `m.from_tag`, `m.to_user`, `m.to_tag`, `m.src`, `m.body` | The message's fields. |
| `m.sdp` | The body as an SDP object. It is a copy: edit it, then set it back with `m.sdp = s`. |
| `m.retransmission` | `true` for a copy of a message already received. Only a UA with `auto_retransmit = false` lets copies reach the script. |
| `m.time` | When the message was sent or received, as in its log line, in milliseconds since 1970; nil for a message not sent. Subtract two times to check a delay: `check(busy.time - invite.time >= 30000, "486 too early")`. |
| `m:header(name [, i])`, `m:headers(name)` | The first (or i-th) value of a header, or all its values. |
| `m:copy(name)` | The header lines as they were written, to paste in a template. |
| `m:param(name, p)`, `m:uri_param(name, p)` | A parameter of the header, or of the URI in it. |
| `m:contact_uri()`, `m:branch()`, `m:route_set()` | Values for the next requests of the dialog: the Contact URI, the top Via branch, the Route lines. |
| `m:set(name, v)`, `m:add(name, v)`, `m:remove(name)`, `m.body = text` | Edits headers and the body. |
| `m:authorize(challenge, user, password)` | Adds the digest credentials that answer a 401 or 407. |


### SDP and RTP

| Call | What it does |
|---|---|
| `sdp.parse(text)` | Reads an SDP. |
| `sdp.answer(offer, {ip, port})` | Answers an offer with PCMA, or PCMU when PCMA is not offered (and telephone-event), and declines the other streams. |
| `s:get(type)`, `s:set(type, value)`, `s:add(line)`, `s.media[i]` | Reads and edits lines, as in `s:get("c")`. |
| `md:get`, `md:set`, `md:add`, `md:set_attr(name [, value])`, `md:remove_attr(name)`, `md.port`, `md.kind` | The same for one media section. |
| `a.rtp:start{ to = sdp, codec?, send = "silence" }` | Sends RTP to the audio address of `sdp`, using PCMA by default or PCMU when the SDP has no PCMA. Set `codec = "0"` for PCMU or `codec = "8"` for PCMA when the negotiated codec is known separately. If the peer’s audio stream does not list that payload type, the scenario logs the mismatch and fails before RTP starts. The send mode is `"silence"` (the default), `"tone"` or `"echo"`. |
| `a.rtp:stop()`, `a.rtp:stats()` | Stops sending; returns `{sent, received, lost, src}`. |
| `a.rtp:dtmf(digits [, {duration, pause}])` | Sends `0`-`9`, `*`, `#`, `A`-`D` as RFC 4733 telephone-events in place of the audio, and returns once the last digit is sent. Each digit lasts `duration` (100 by default, 20 to 8000), and `pause` (100 by default, at least 40) separates two digits. The stream must be started with `"silence"` or `"tone"` on an SDP that has telephone-event. |


### Helpers

| Call | What it does |
|---|---|
| `sleep(ms)`, `log(...)`, `vars` | Waits; writes to the log; holds the `--vars` and `-v` values. |
| `check(cond, msg)`, `fail(msg)` | Records a failure: `check` goes on, `fail` stops the file. |
| `check_header(m, name [, text])` | The header is present (and one of its values contains `text`). |
| `check_header_match(m, name, pattern)` | One of the header's values matches the Lua pattern. |
| `check_no_header(m, name)` | The header is absent. |
| `check_body(m [, line])` | The message has a body (with this exact line). |
| `check_no_body(m [, line])` | The message has no body (or not this line). |


## Generate a scenario from a capture

```
siptwin gen --sut 10.0.0.2 -o call.lua call.pcap
siptwin run -v sut=192.0.2.2:5060 -v a=192.0.2.9:5061 call.lua
```

`--sut` gives the SUT's addresses in the capture, separated by commas: `ip[:port]`; an `ip` alone matches all its ports, such as 5060 and 5080. Every other endpoint that talks to the SUT becomes a UA: `alice`, then `bob`.

The generated scenario:

- sends and expects the messages in the capture's order, with the capture's timing;
- turns values that come from earlier messages (tags, Contact, route set) into references to those messages, so it follows the SUT's new values at run time;
- checks the order of the messages, not their content: add `check_` lines where it matters;
- ends with `expect_none(500)` on each UA, so a message the SUT sends after the capture's last one fails the test;
- computes at run time the credentials of a request that answers a 401 or 407: pass `-v password=...`.

The top of the generated file lists the addresses you can change with `-v`: `a` and `b` for the UAs, `sa` and `sb` for the SUT address each one talks to, and `sut` for all SUT addresses. Passing the same `-v` to `gen` makes them the scenario's defaults.


## License

Apache-2.0
