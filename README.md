# siptwin - SIPp reinvented

siptwin tests a SIP server by playing the user agents (UAs) around it. A scenario, written in Lua, says what each UA sends, what must come back, and what to check. siptwin runs it and reports PASS or FAIL.

It can also turn the pcap of a real call into a scenario to replay.

Scope: SIP over UDP and IPv4, one call per scenario file (with 1 or 2 legs), and G.711 RTP (silence, a tone, a WAV file, captured packets or an echo) with RTCP. It is made for functional tests, not load tests.


## Contents

- [Install](#install)
- [Quickstart: a first scenario](#quickstart-a-first-scenario)
- [Next steps](#next-steps)
- [Command line](#command-line)
- [Start from a real call](#start-from-a-real-call)
- [Behavior](#behavior)
- [API reference](#api-reference)
- [License](#license)


## Install

Requires Go 1.27 or later.

```
make
make check
make examples
```


## Quickstart: a first scenario

This scenario tests a simple call through the SIP server under test (the *SUT*): alice calls bob, they talk for two seconds, and alice hangs up.

```
alice (:5061)  --->  SUT (10.0.0.2:5060)  --->  bob (:5070)
```

alice and bob are UAs played by siptwin, each with its own UDP port. Both are in the same file, so one script sees both sides of the call. Set up the SUT so that calls to `bob` go to this machine, port 5070.

Put the six blocks below, one after the other, in a file named `first_call.lua`.


### 1. Create the UAs

```lua
local alice = ua { name = "alice", bind = ":5061", remote = vars.sut }
local bob   = ua { name = "bob",   bind = ":5070", remote = vars.sut }
```

`bind` is the local port. `remote` is where the UA sends its requests. `vars.sut` comes from the command line: `-v sut=10.0.0.2:5060`.


### 2. Alice sends the INVITE

A SIP message is written as it looks on the wire. siptwin fills in each `{{...}}`:

```lua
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
```

`local_ip`, `local_port`, `remote_ip`, `rtp_port`, `call_id` and `tag` are alice's own values; `branch` is new for each message. Line endings and Content-Length need not be right: siptwin fixes them.


### 3. Bob answers

```lua
local inv = bob:expect("INVITE")
bob:reply(inv, 180)
bob:reply(inv, 200, {
  sdp = sdp.answer(inv.sdp, { ip = bob.local_ip, port = bob.rtp_port }),
})
```

`expect` waits for the INVITE (5 seconds at most) and returns it. Any other message fails the test.

`reply` builds the response from the request: it copies Via, From, To, Call-ID and CSeq, and adds a To tag and a Contact. `sdp.answer` builds an answer to alice's SDP offer.


### 4. Alice gets the 200 and sends the ACK

```lua
local ok = alice:expect { 200, method = "INVITE", skip = { 100, 180 } }
alice:ack(invite, ok)
bob:expect("ACK")
```

`skip` is used to ignore the 100 Trying and the 180 Ringing. `ack` builds the ACK from the INVITE and the 200.


### 5. Talk

```lua
alice.rtp:start { remote_sdp = ok.sdp,  send = "tone" }
bob.rtp:start   { remote_sdp = inv.sdp, send = "echo" }
sleep(2000)
alice.rtp:stop()
bob.rtp:stop()
check(alice.rtp:stats().received > 0, "alice got no media from bob")
```

alice sends a tone to the address in bob's SDP. bob sends each packet it gets to the address in alice's SDP, unchanged and as it arrives. `check` records a failure when its condition is false, and the script goes on.


### 6. Alice hangs up

```lua
alice:bye(ok)
bob:reply(bob:expect("BYE"), 200)
alice:expect { 200, method = "BYE" }
```

`alice:bye(ok)` uses the dialog established by the 200. It sends the BYE to the latest Contact through the dialog's route set and advances the CSeq.


### 7. Run it

```
$ siptwin run -v sut=10.0.0.2:5060 first_call.lua
12:00:01.120 first_call  alice -> 10.0.0.2:5060  INVITE sip:bob@10.0.0.2 + SDP (PCMU,PCMA)
12:00:01.124 first_call  bob <- 10.0.0.2:5060  INVITE sip:bob@10.0.0.3:5070 + SDP (PCMU,PCMA)
12:00:01.125 first_call  bob -> 10.0.0.2:5060  180 Ringing (INVITE)
...
12:00:03.131 first_call  alice <- 10.0.0.2:5060  200 OK (BYE)
PASS  first_call (2.01s)
1 passed, 0 failed, 0 error(s)
```

Without a SUT, `-v sut=127.0.0.1:5070` sends alice's call directly to bob.

Each file ends with one result:

- **PASS**: every check passed.
- **FAIL**: a `check`, an `expect` or `fail()` failed.
- **ERROR**: the script is broken (a Lua error, a missing file), or the run was stopped (Ctrl-C, `--timeout`).

The exit code is 0 when all files pass, 1 when one fails, and 2 on an error.


## Next steps

[examples/](examples) has complete scenarios that run on 127.0.0.1 with no SUT: a call with RTP, CANCEL, a 302 redirect, a late offer, hold, header and SDP injection, branching on the answer, and REGISTER.


### Check what the SUT sent

```lua
local inv = bob:expect("INVITE")
check(inv.from_user == "alice", "wrong caller")
check_header(inv, "Reason", "cause=16")
check_no_header(inv, "X-Internal")
```

A failed `check_` helper shows what it found:

```
FAIL  t  t.lua:3: INVITE sip:bob@10.0.0.3: Reason "Q.850;cause=17" does not contain "cause=16"
```

`check` and the `check_` helpers record the failure and go on; `fail(msg)` stops the file at once.


### Accept more than one answer

List the messages that may come: `expect` returns the first one, and the script follows its status.

```lua
local resp
repeat
  resp = alice:expect { 180, 183, 200, 486, method = "INVITE", skip = { 100 } }
  if resp.status == 183 then
    alice.rtp:start { remote_sdp = resp.sdp }   -- early media
  end
until resp.status >= 200
```

`skip` names the messages that may arrive in the meantime and that the script does not care about: they are logged with `(skipped)`, and `expect` keeps waiting. Any message neither listed nor skipped fails the test. Here the SUT's 100 Trying is skipped, while 180 and 183 are listed because the script acts on them. `skip` takes methods too, as in `skip = { "OPTIONS" }`.

Run `siptwin run -v answer=early examples/branch.lua` to see [Alice and Bob exchange early media](examples/branch.lua) between the 183 and the 200.


### Add or change headers and SDP

Add headers to a reply:

```lua
bob:reply(inv, 486, { reason = "Busy Here", headers = { Reason = "Q.850;cause=17" } })
```

Or build a message with `render`, edit it, then send it:

```lua
local m = alice:render(invite_tpl)     -- invite_tpl: the INVITE text of step 2
m:add("P-Asserted-Identity", "<sip:+33100000001@carrier.example>")
m:remove("User-Agent")
local offer = m.sdp                    -- a copy: edit it, then put it back
offer.media[1]:set_attr("ptime", "30")
m.sdp = offer
alice:send(m)
```

See [examples/inject.lua](examples/inject.lua).


### Register

```lua
local bob = ua { name = "bob", bind = ":5070", remote = vars.sut }
bob:register { user = "1001", password = vars.password }
```

`register` matches the Call-ID, CSeq and top Via branch of the REGISTER it sent. It logs and skips responses to earlier REGISTERs with the same Call-ID and a lower CSeq.

When the SUT answers 401 or 407, `register` sends the REGISTER again with digest credentials: MD5, SHA-256 or SHA-512-256 (RFC 8760), from the first challenge that offers one of them. For other requests, the script answers the challenge with `m:authorize(challenge, user, password)`, as [examples/register.lua](examples/register.lua) does.

To play the registrar or the carrier of a SUT that authenticates, challenge its request and check the credentials of the next one:

```lua
local first = registrar:expect("REGISTER")
local challenge = registrar:challenge(first)   -- a 401 with a Digest challenge
local reg = registrar:expect("REGISTER")
check_auth(reg, challenge, "1001", vars.password)
registrar:reply(reg, 200)
```


### Keep settings in a file

```
$ cat lab1.vars
# lab 1
sut = 10.0.0.2:5060
password = secret
$ siptwin run --vars lab1.vars first_call.lua
```

`-v` values win over the file. Values in `vars` are strings. Numeric options accept them directly, so `expires = vars.expires` with `-v expires=0` unregisters. An invalid number raises a script error.

`auto_options`, `auto_retransmit` and `raw` require booleans. To keep the default when a variable is absent, use `raw = vars.raw == "true"` or `auto_options = vars.auto_options ~= "false"`.


## Command line

```
siptwin run [flags] file.lua...
  -v, --var key=value   set vars.key in the scenarios (repeatable)
      --vars path       read vars from a file of key=value lines
      --pcap path       record all SIP and RTP traffic to a pcap file
      --verbose         log full messages, not only their first line
      --timeout 10m     stop the run after this long (default: no limit)

siptwin gen [flags] capture.pcap
      --sut ip[:port],...  the SUT's addresses in the capture (required)
  -o, --out base           write the scenario to base.lua, with or without .lua (default: standard output)
  -m, --media              also save each UA's captured RTP as base_A_rtp.pcap, for the scenario to send (needs -o)
```

The files run one after another. Ctrl-C or `--timeout` stops the file that runs, and the files after it are counted as not run.


## Start from a real call

Turn a capture of one call into a scenario:

```
siptwin gen --sut 10.0.0.2 -o call.lua call.pcap
siptwin run -v sut=192.0.2.2:5060 -v a=192.0.2.9:5061 call.lua
```

`--sut` lists the SUT's addresses in the capture, `ip[:port]` separated by commas; an `ip` alone matches all its ports. Every other endpoint that talks to the SUT becomes a UA: `A`, then `B`.

The generated scenario:

- sends and expects the messages in the capture's order, with the capture's timing;
- follows the SUT's values at run time (tags, Contact, route set) instead of the captured ones;
- checks the order of the messages, not their content: add `check_` lines where it matters;
- ends with `expect_none(500)` on the first UA and `expect_none(0)` on the other, which checks what reached it during that wait, so an extra message from the SUT fails the test;
- answers 401 and 407 challenges when run with `-v password=...`.

The generated scenario sends RTP to the live peer address and port of the first audio stream accepted by both sides. The captured SDP directions determine which UA sends, including during early media, hold and resume. Late offers can be answered in ACK or PRACK (RFC 3262).

With `-m`, each UA sends the RTP it sent in the capture: `siptwin gen --sut 10.0.0.2 -m -o call call.pcap` writes `call.lua`, `call_A_rtp.pcap` and `call_B_rtp.pcap`, side by side. Each file holds the datagrams the UA sent from an audio address of its SDP, from its first `rtp:start` on, RFC 4733 events included. It leaves out RTCP, even with rtcp-mux, since the captured reports describe the captured call: add `rtcp = true` to `rtp:start` for live ones. The scenario sends them as they are, each at its captured time after the first, and nothing in between or after, so the call must negotiate the captured payload types. A UA that sent no such datagram gets no file and sends silence, as all UAs do without `-m`. The media files hold the captured voice, so they are as sensitive as the capture.

A reply that echoes an `X-` header reads it from the live request. Settings such as `Accept-Language` and `Max-Forwards` retain their captured values.

The generator keeps unmatched credentials as captured, including their original URI. When several Digest credentials share a header name and realm, it keeps all of them because `authorize` would replace them with one value. Captured credentials may need editing if the SUT issues a fresh nonce.

The top of the file lists the addresses that `-v` can change: `a` and `b` for the UAs, `sa` and `sb` for the SUT address each one talks to, and `sut` for all of them. A bare IP uses a free port for a UA bind and port 5060 for a SUT address.


## Behavior

- **Destination.** Requests are sent to the UA's `remote`, whatever their Request-URI and Route headers; responses are sent to the source address of the request they answer. The `to = "ip[:port]"` option overrides the destination.
- **Retransmissions.** Over UDP, the first retry comes after `t1`. The interval doubles until the UA has waited 64 times `t1`. An INVITE stops on any response. Other requests and INVITE final responses use a maximum interval of `t2` and stop on a final response or ACK, respectively. After a provisional response, a non-INVITE request repeats every `t2`. A reliable provisional response (RFC 3262) repeats until the matching PRACK or a final response to that INVITE in the same dialog.
- **Duplicates.** The UA answers copies from the SUT with its cached response or ACK. The log marks resent messages with `(retransmission)`. With `auto_retransmit = false`, the UA sends each message once and copies reach `expect` with `m.retransmission` set.
- **Dialog routing.** Requests within a dialog carry the remote target in the Request-URI and the route set in Route headers: every proxy is taken for a loose router, and strict routing (RFC 3261 section 12.2.1.1) is unsupported. The UDP destination still follows `remote` or `to`.
- **Automatic answers.** A UA answers OPTIONS pings outside a dialog with 200, even while the script sleeps, unless `auto_options = false`. These answers appear in the log with `(answered 200 automatically)` and the pings never reach `expect`. Requests within a dialog, such as INFO, NOTIFY, UPDATE or a session refresh, always reach the script.
- **Stray messages.** Late messages that belong to no test, such as those of an earlier file, are logged and ignored.
- **Calls left up.** When a file fails or stops, siptwin drains queued messages and rejects pending incoming INVITEs with 487. It waits for the SUT's ACK of a failure response to an incoming INVITE, so the ACK appears in the log, for at most the one second the cleanup takes. It cancels a pending outgoing INVITE only after a provisional response such as 100 Trying or 180 Ringing. If no response arrived, it moves on without waiting.
- **Established dialogs.** During cleanup, siptwin sends any missing ACKs and ends each answering fork with its own BYE. The BYE uses the latest Contact from a successful INVITE, re-INVITE or UPDATE. A UA that answered the INVITE sends its BYE once the SUT has acknowledged the 200 (RFC 3261 section 15), or at the end of the cleanup's second if no ACK came.


## API reference

All times are in milliseconds. Omit an option or set it to `nil` to use its default. Unknown options, invalid option types, unknown fields and arguments beyond those a function takes raise a script error, except a trailing `nil`. Optional fields such as `status` on a request can be `nil`.


### User agents

| Call | What it does |
|---|---|
| `ua{ name, bind, remote, rtp_port, auto_options, auto_retransmit, t1, t2 }` | Creates a UA. Only `name` is required. `bind` is `"ip:port"`, `":port"` or `"ip"`; without it the UA takes a free port. `remote` is `"ip[:port]"` (port 5060 by default). `rtp_port` is the RTP port, a free even one by default; RTCP takes the next one. The UA answers OPTIONS pings outside calls by itself unless `auto_options = false` (see [Behavior](#behavior)), and handles retransmissions unless `auto_retransmit = false`. `t1` (default 500) and `t2` (default 4000, at least `t1`) are the retransmission timers of RFC 3261 section 17. |
| `a.name`, `a.local_ip`, `a.local_port`, `a.remote_ip`, `a.remote_port`, `a.rtp_port`, `a.call_id`, `a.tag` | The UA's values, also usable in templates. |
| `a:new_call()` | Starts a new call: a new Call-ID and tag. |


### Sending

| Call | What it does |
|---|---|
| `a:send(tpl [, vars [, {raw, to}]])` | Expands a template and returns the sent message. With `raw = true`, sends the expanded bytes verbatim and returns no value for unparseable SIP. |
| `a:render(tpl [, vars])` | Builds an editable message without sending it. |
| `a:send(m [, nil, {raw, to}])` | Sends an edited message and returns the sent copy. Use `nil` in the variables position when passing options. With `raw = true`, the supplied Content-Length is preserved. |
| `a:reply(req, code [, opts])` | Answers a request. Options: `reason`, `headers`, `remove`, `sdp`, `body`, `content_type`. |
| `a:challenge(req [, {code, realm, algorithm}])` | Answers a request with a digest challenge, and returns it: a 401 for a REGISTER, a 407 for other requests, unless `code` says otherwise. `realm` defaults to the host of the Request-URI, `algorithm` to `"MD5"` (or `"SHA-256"`, `"SHA-512-256"`). The challenge offers qop auth. ACK and CANCEL are never challenged. |
| `a:cancel(invite [, opts])`, `a:ack(invite, resp [, opts])` | Sends the CANCEL or the ACK of an INVITE. Options: `headers`, `remove`, `sdp`, `body`, `content_type`, `to`. |
| `a:bye(m [, opts])`, `a:reinvite(m [, opts])` | Sends a BYE or a re-INVITE in the confirmed dialog identified by the Call-ID and both tags of `m`. The initial INVITE also identifies the dialog if exactly one fork answered with a 2xx. The request goes to the other side's latest Contact through the route set, with the UA's next CSeq in the dialog. A re-INVITE carries the UA's Contact, and its offer goes in `sdp`. Options as for `cancel`. |
| `a:prack(resp [, opts])` | Acknowledges a reliable provisional response to the UA's own INVITE or re-INVITE (RFC 3262). The PRACK names the response in RAck and uses its Contact. A re-INVITE keeps the established route set. Options as for `cancel`. |
| `a:register{ user, password, domain, expires, timeout, to, headers, remove }` | Registers, answering a 401 or 407, and returns the 200. `domain` defaults to the SUT's IP, `expires` to 3600; `expires = 0` unregisters. |

Templates look up names in the supplied variables table, then the UA's built-in values, then Lua globals. Pass local variables explicitly, as in `alice:send(tpl, { ok = ok })`. The [message editing example](examples/inject.lua) shows how to change headers and SDP before sending.

`headers` is a table `{Name = value}`, or text with one header per line (a template, kept in order). Each header replaces any header of the same name. `remove` takes a list of header names, such as `{"Record-Route"}`.

Choose one body option. Use `sdp` for an SDP object or template, or `body` for a string with an optional `content_type`.


### Waiting

| Call | What it does |
|---|---|
| `a:expect("BYE")`, `a:expect(200)` | Waits for this request or response, and returns it. |
| `a:expect{ 200, 486, "BYE", method = "INVITE", skip = {100, 180}, timeout = 10000 }` | Waits for any of the messages listed and returns the first. `method` is the method the responses answer, `skip` the messages to let by, `timeout` defaults to 5000. |
| `a:expect_none(ms)` | Fails if a message arrives within `ms`, or was already queued, in which case the failure says how many milliseconds earlier it was received. |


### Messages

| Call | What it does |
|---|---|
| `m.status`, `m.reason`, `m.method`, `m.uri`, `m.call_id`, `m.cseq`, `m.cseq_method`, `m.from_user`, `m.from_tag`, `m.to_user`, `m.to_tag`, `m.src`, `m.body` | The message's fields. |
| `m.sdp` | The body as an SDP object. It is a copy: edit it, then put it back with `m.sdp = s`. |
| `m.time` | When the message was sent or received, in milliseconds since 1970; nil for a message not sent. Subtract two times to check a delay. |
| `m.retransmission` | `true` for a copy of a message already received (only with `auto_retransmit = false`). |
| `m:header(name [, i])`, `m:headers(name)` | The first (or i-th) value of a header, or all its values. |
| `m:copy(name)` | The header lines as written, to paste in a template. |
| `m:param(name, p)`, `m:uri_param(name, p)` | A parameter of the header, or of the URI in it. |
| `m:contact_uri()`, `m:branch()`, `m:route_set()` | The Contact URI, the top Via branch, the Route lines for the next requests of the dialog. |
| `m:set(name, v)`, `m:add(name, v)`, `m:remove(name)`, `m.body = text` | Edits headers and the body. |
| `m:authorize(challenge, user, password)` | Answers the first supported Digest challenge in a 401 or 407 using MD5, SHA-256 or SHA-512-256. Replaces only Digest credentials with the same header name and realm. |


### SDP and RTP

| Call | What it does |
|---|---|
| `sdp.parse(text)` | Reads an SDP. |
| `sdp.answer(offer, {ip, port})` | Accepts the first audio stream with a non-zero port and PCMA or PCMU. Prefers PCMA on that stream, includes telephone-event when offered, and declines the other streams. |
| `s:get(type)`, `s:set(type, value)`, `s:add(line)`, `s.media[i]` | Reads and edits lines, as in `s:get("c")`. |
| `md:get`, `md:set`, `md:add`, `md:set_attr(name [, value])`, `md:remove_attr(name)`, `md.port`, `md.kind` | Edits one media section. Setting a direction with `set_attr` replaces any existing `sendrecv`, `sendonly`, `recvonly` or `inactive` in that section. |
| `a.rtp:start{ remote_sdp = sdp, local_sdp, codec, send, rtcp, rtcp_interval }` | Starts sending. Selects the same audio stream as `sdp.answer` by default. `remote_sdp` is the other side's SDP, which gives the destination. With `local_sdp`, pairs the local and remote media sections by position (RFC 3264) and selects the first enabled audio stream with a common codec. Prefers PCMA, then PCMU. Set `codec` to `8` (PCMA) or `0` (PCMU) as a number or string to require that codec. `send` is `"silence"` (the default), `"tone"`, `"echo"` or a file, as listed below. `rtcp` and `rtcp_interval` set the reports, as described in RTCP below. A later `start` changes the destination, codec, `send` and reports. |
| `a.rtp:stop()` | Stops sending. Receiving and counting continue. |
| `a.rtp:stats()` | Returns `{sent, received, lost, src, payload_types, digits, rtcp}`. `sent` counts what the UA sent from its RTP port, echoed and replayed datagrams included, except the RTCP that `rtcp.sent` counts. `received`, `lost`, `src` and `payload_types` cover RTP only: `lost` counts per source (RFC 3550 appendix A.3), and `src`, the source of the last packet, is nil until one arrives. `payload_types[8]` counts received PCMA packets. A payload type that never arrived counts as 0. |
| `a.rtp:dtmf(digits [, {duration, pause}])` | Sends `0`-`9`, `*`, `#`, `A`-`D` as RFC 4733 events. `duration` (20 to 8000) and `pause` (at least 40) default to 100. The stream must send `"silence"`, `"tone"` or a WAV file, to an SDP with telephone-event. |

`send` takes:

- `"silence"` or `"tone"`: G.711 silence or a 1 kHz tone, in 20 ms packets;
- `"echo"`: each datagram that reaches the RTP port, RTP or not, unchanged and as it arrives, to the RTP destination, and each one that reaches the RTCP port to the RTCP destination;
- the path of a `.wav` file of 8 kHz mono audio, in 16-bit PCM, A-law or mu-law: its samples in the selected codec, then silence;
- the path of a `.pcap` or `.pcapng` file: every UDP datagram in it as it is, from the RTP port to the RTP destination, each at its time after the first, and nothing in between or after. The datagrams keep their payload types, SSRC and sequence numbers.

A relative path starts at the scenario's directory. A file that cannot be read, or another format, raises a script error. A file keeps its own clock from the `start` that begins it: what comes due while the stream is stopped, or a WAV frame due during DTMF, is skipped. A `start` with the same file resumes it at the current time, unless a `start` with another `send` came in between, which makes the file start over.

`digits` lists received DTMF digits such as `"12#"` in arrival order, each event once per source and RTP timestamp. Only complete reports matching the telephone-event payload type in the SDP passed to `start` contribute digits. Packets received before `start` or with a different payload type still count in `payload_types`.

**RTCP** (RFC 3550). A UA reads the RTCP that reaches its RTCP port, whether it sends any or not. With `rtcp = true`, `start` makes it report every `rtcp_interval` ms (5000 by default, at least 20) from one interval later until the file ends, after `rtp:stop` too. `rtcp_interval` requires `rtcp`. Each report speaks for the stream the UA sent last: its own, or during a replay the source of the file's latest RTP packet, by its SSRC. It is an SR if that stream sent RTP since the last report, else an RR, with a block per source received since the last report and the CNAME `name@local_ip`. The last one, when the file ends, carries a BYE. A later `start` without `rtcp` stops the reports, with no BYE. Reports go to the port and address of `a=rtcp` in `remote_sdp` (RFC 3605), else to the RTP port + 1. When the UA sends reports or echoes RTCP, `start` fails on an `a=rtcp` other than a port with an optional `IN IP4` address.

RTCP shares the RTP port (RFC 5761) when the audio sections that `start` selects carry `a=rtcp-mux` in both `remote_sdp` and `local_sdp`. Without `local_sdp`, it does not, and RTCP that reaches the RTP port counts as RTP, among `payload_types` 72 to 76. `sdp.answer` leaves `a=rtcp-mux` out: add it to the answer to accept it. An echo sends no report of its own, so `rtcp` does not go with `send = "echo"`.

`stats().rtcp` is `{received, sent, sender, report, cname, bye}`:

- `received` counts valid compound packets, and `sent` the UA's reports and what an echo or a replay sent as RTCP: from the RTCP port, or with rtcp-mux from the RTP port with an RTCP packet type;
- `sender` is `{packets, octets}` from the latest SR;
- `report` is `{fraction_lost, lost, highest_seq, jitter, rtt}` from the latest report block about a stream the UA sends, its own or a replayed one: `fraction_lost` from 0 to 1, `jitter` and `rtt` in milliseconds, and `rtt` nil until the block answers an SR of the UA;
- `cname` is the latest SDES CNAME, and `bye` is true once a BYE arrived.

`sender`, `report` and `cname` are nil until one arrives.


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
| `check_auth(m, challenge, user, password)` | The message has the digest credentials of `user` with `password` that answer `challenge`, the 401 or 407 sent for it. |

Scripts can also use Lua's standard libraries, such as `io` to read data files and `os` to run commands.

`require` loads Lua modules (not C modules) from `package.path`. The `LUA_PATH` environment variable sets it, and `;;` in it stands for the default, which starts with `./?.lua`: the directory siptwin runs from, not the script's. To load modules from a directory next to the script, set the path at the top of each file, since each file starts with a new Lua state:

```lua
local dir = debug.getinfo(1, "S").source:match("^(.*/)") or "./"
package.path = dir .. "lib/?.lua;" .. package.path
local helpers = require "helpers"   -- lib/helpers.lua
```


## License

Apache-2.0
