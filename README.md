# siptwin - SIPp reinvented

siptwin tests a SIP server by playing the user agents (UAs) around it. A scenario, written in Lua, says what each UA sends, what must come back, and what to check. siptwin runs it and reports PASS, FAIL or ERROR.

It can also turn the pcap of a real call into a scenario to replay.

It covers:

- SIP over UDP, TCP or TLS, and IPv4;
- calls with one or two legs, one or several per scenario file;
- G.711 RTP (silence, a tone, a WAV file, captured packets or an echo), DTMF and RTCP.

It is made for functional tests, not load tests. See [Limits](#limits) for what is unsupported.


## Contents

- [Install](#install)
- [Quickstart: a first scenario](#quickstart-a-first-scenario)
- [Next steps](#next-steps)
- [Command line](#command-line)
- [Start from a real call](#start-from-a-real-call)
- [Behavior](#behavior)
- [API reference](#api-reference)
- [Limits](#limits)
- [License](#license)


## Install

Requires Go 1.27.5 or later.

```
go install github.com/sipsolutions/siptwin/cmd/siptwin@latest
```

This puts `siptwin` in `$(go env GOPATH)/bin` by default. The commands below assume that this directory is on the `PATH`.

To build from a checkout instead:

```
make             # builds cmd/bin/siptwin
make examples    # runs the scenarios of examples/ on 127.0.0.1
make check       # runs the linters and all the tests
```

`make check` needs [gosec](https://github.com/securego/gosec).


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

`skip` lets the 100 Trying and the 180 Ringing go by. `ack` builds the ACK from the INVITE and the 200.


### 5. Talk

```lua
alice.rtp:start { remote_sdp = ok.sdp,  send = "tone" }
bob.rtp:start   { remote_sdp = inv.sdp, send = "echo" }
sleep(2000)
alice.rtp:stop()
bob.rtp:stop()
check(alice.rtp:stats().audible > 0, "alice hears nothing from bob")
```

alice sends a tone to the address in bob's SDP. bob sends each packet it gets to the address in alice's SDP, unchanged and as it arrives. `audible` counts the packets alice got that are not silence. `check` records a failure when its condition is false, and the script goes on.


### 6. Alice hangs up

```lua
alice:bye(ok)
bob:reply(bob:expect("BYE"), 200)
alice:expect { 200, method = "BYE" }
```

`alice:bye(ok)` builds the BYE for the dialog that the 200 established: Request-URI, Route headers, tags and next CSeq.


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
- **FAIL**: a `check`, an `expect`, a send or `fail()` failed.
- **ERROR**: the script is broken (a Lua error, a missing file), or the run was stopped (Ctrl-C, `--timeout`).

The exit code is 0 when all files pass, 1 when one fails, and 2 on an error or when files were not run.


## Next steps

[examples/](examples) has complete scenarios that run on 127.0.0.1 with no SUT: a call with RTP, a call over TCP, CANCEL, a 302 redirect, a late offer, hold, header and SDP injection, branching on the answer, and REGISTER.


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

A 101-199 response with `Require: 100rel` cannot be skipped: the SUT waits for its PRACK, so the test fails. List it, then answer it with `prack`.

Run `siptwin run -v answer=early examples/branch.lua` to see alice and bob exchange early media between the 183 and the 200, as [examples/branch.lua](examples/branch.lua) does.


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

`register` returns the 200. When the SUT answers 401 or 407, it sends the REGISTER again, once, with digest credentials: MD5, SHA-256 or SHA-512-256, from the first challenge that offers one of them. Late responses to an earlier REGISTER of the UA are logged and skipped.

For other requests, the script answers the challenge with `m:authorize(challenge, user, password)`, as [examples/register.lua](examples/register.lua) does.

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

`-v` values win over the file.

Values in `vars` are strings:

- Numeric options accept them, so `expires = vars.expires` with `-v expires=0` unregisters. A string that is not a number raises a script error.
- `auto_options`, `auto_retransmit`, `raw` and `rtcp` take only booleans. Compare the string instead: `raw = vars.raw == "true"`, or `auto_options = vars.auto_options ~= "false"` for an option that is on by default.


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

`siptwin -v` or `siptwin --version` prints the version and the commit date. The date is empty in a binary installed with `go install ...@latest`.


## Start from a real call

Turn a capture of one call into a scenario, then run it against the SUT:

```
siptwin gen --sut 10.0.0.2 -o call.lua call.pcap
siptwin run -v sut=192.0.2.2:5060 -v a=192.0.2.9:5061 call.lua
```

`--sut` lists the SUT's addresses in the capture, `ip[:port]` separated by commas; an `ip` alone matches all its ports. Every other endpoint that talks to the SUT becomes a UA: `A`, then `B`. Capture at a single point, because merged captures can put messages out of order.


### What the scenario does

- It sends and expects the messages in the capture's order, with the capture's timing.
- It follows the SUT's values at run time (tags, Contact, route set) instead of the captured ones. A reply that echoes an `X-` header reads it from the live request. Settings such as `Accept-Language` and `Max-Forwards` keep their captured values.
- It checks the order of the messages, not their content: add `check_` lines where it matters.
- It ends with `expect_none(500)` on the first UA and `expect_none(0)` on the other, which checks what reached it during that wait. An extra message from the SUT therefore fails the test.


### Addresses

The top of the file lists the addresses that `-v` can change:

| Variable | Address |
|---|---|
| `a`, `b` | Where each UA binds. A bare IP uses a free port. |
| `sa`, `sb` | The SUT address each UA talks to. A bare IP uses port 5060. |
| `sut` | The SUT address for every UA whose `sa` or `sb` is not set. |


### Credentials

With `-v password=...`, the scenario answers the SUT's 401 and 407 challenges.

Some captured credentials stay as they are, original URI included:

- those that match no challenge in the capture;
- several Digest credentials with the same header name and realm, because `authorize` would replace them with one.

They may need editing if the SUT issues a fresh nonce.


### Media

Each UA sends RTP to the live address and port of the first audio stream that both sides accepted. The captured SDP directions determine which UA sends, including during early media, hold and resume. Late offers, answered in the ACK or the PRACK, are followed too.

The UAs send silence by default. With `-m`, they send the RTP of the capture:

```
siptwin gen --sut 10.0.0.2 -m -o call call.pcap
```

This writes `call.lua`, `call_A_rtp.pcap` and `call_B_rtp.pcap`, side by side.

- Each media file holds the datagrams the UA sent from an audio address of its SDP, from its first `rtp:start` on, RFC 4733 events included. A UA that sent none gets no file and sends silence.
- The scenario sends them as they are, each at its captured time after the first, and nothing in between or after. The call must therefore negotiate the captured payload types.
- RTCP is left out, even with rtcp-mux, since the captured reports describe the captured call. Add `rtcp = true` to `rtp:start` for live ones.

The media files hold the captured voice, so they are as sensitive as the capture.


## Behavior

### Where messages go

Requests are sent to the UA's `remote`, whatever their Request-URI and Route headers. Responses are sent to the source address of the request they answer. The `to = "ip[:port]"` option overrides both.

Requests within a dialog carry the remote target in the Request-URI and the route set in Route headers. Every proxy is taken for a loose router: strict routing is unsupported.


### TCP and TLS

With `transport = "tcp"` or `"tls"`, a UA listens on its `bind` address and opens a connection, from a free port, when it sends to an address it has none with. The UA keeps every connection, whichever side opened it, until the SUT closes it or the file ends:

- A request goes on the connection to `remote`, or to the address in `to`. A response goes to the address its request came from.
- The SUT can send on the UA's connection or open its own to the UA's Contact. `m.src` tells them apart: on the UA's connection it is the address the UA sent to.
- When the SUT closes a connection, the log says so and waits go on, since the SUT may open another one. A request sent after that opens a new connection. One sent just before may be lost. If the SUT opened a connection and closed it, a response to a request from it is a FAIL.
- A connection that is refused, not ready within 5 seconds, or broken during a send is a FAIL.
- Every message received needs a Content-Length. Without a valid one, the log shows the first line, and the UA closes the connection. With one larger than the body, the UA waits for the rest, and the log shows the first line only when the connection closes.

Templates name the transport themselves: `Via: SIP/2.0/TCP ...` and `;transport=tcp` in the Contact, or `TLS` and `tls`. The messages that siptwin builds, such as those of `reply`, `bye` and `register`, follow the UA's transport. See [examples/tcp.lua](examples/tcp.lua).

With [`raw = true`](#sending), a message can also go in several sends, provided `auto_retransmit = false`, and `a:send("\r\n\r\n", nil, { raw = true })` sends a keepalive. Keepalives received are ignored.

`--pcap` records the messages as TCP segments, without the opening and closing of the connections, and decrypted for TLS. On ports other than 5060, Wireshark may need *Decode As... SIP*.

**TLS** works like TCP, with the certificates that the [`tls` option](#user-agents) names:

- A SUT certificate that does not verify is a FAIL that says why.
- The UA presents its own certificate on the connections the SUT opens, and to a SUT that asks for one. A SUT that verifies it refuses the self-signed default. It may do so after the UA's first message, and the log then gives the reason with `connection closed`.
- A connection the SUT opens is accepted without asking for its certificate.


### Retransmissions

A UA repeats what it sends until the answer comes:

| Message sent | Interval | Stops on |
|---|---|---|
| INVITE | `t1`, then doubles | any response |
| Other requests, except ACK | `t1`, then doubles up to `t2`; always `t2` after a provisional response | a final response |
| Final response to an INVITE | `t1`, then doubles up to `t2` | the ACK |
| Reliable provisional response | `t1`, then doubles | the matching PRACK, or a final response to the INVITE in the same dialog |

Every repeat gives up after 64 times `t1`.

Over TCP and TLS, only a 2xx to an INVITE and a reliable provisional response are repeated: a hop beyond the connection may use UDP.

When the SUT repeats a message, the UA sends its last response or ACK again, and the copy never reaches the script. The log marks repeated messages with `(retransmission)`.

With `auto_retransmit = false`, the UA sends each message once, and the SUT's copies reach `expect` with `m.retransmission` set.


### Messages the script does not see

- **OPTIONS pings.** A UA answers OPTIONS outside a dialog with 200, even while the script sleeps, unless `auto_options = false`. The log marks them with `(answered 200 automatically)`.
- **Stray messages.** Late messages that belong to no test, such as those of an earlier file, are logged and ignored.

Requests within a dialog, such as INFO, NOTIFY, UPDATE or a session refresh, always reach the script.


### Cleanup after a failure

A file that passes is left as written: hanging up is up to the script. When a file fails or stops, siptwin ends the calls left up, for at most one second:

- **Messages still queued** are taken first, and a pending BYE or CANCEL of the SUT is answered with 200.
- **An incoming INVITE** without a final response is rejected with 487. siptwin waits for the SUT's ACK of a failure response, so the ACK appears in the log.
- **An outgoing INVITE** is canceled only after a provisional response such as 100 Trying or 180 Ringing. If no response arrived, siptwin moves on without waiting.
- **An established dialog** gets any missing ACK, then a BYE to the latest Contact from a successful INVITE, re-INVITE or UPDATE. Each answering fork gets its own BYE. A UA that answered the INVITE sends its BYE once the SUT has acknowledged the 200, or at the end of the second if no ACK came.

Registrations are left as they are.


## API reference

Times are in milliseconds, except `expires`, which is in seconds. An option left out or set to `nil` takes its default.

Mistakes raise a script error rather than pass unnoticed: an unknown option or field, an option of the wrong type, or an extra argument other than a trailing `nil`. Optional fields can be `nil`, such as `status` on a request.


### User agents

`ua{ ... }` creates a UA. Only `name` is required.

| Option | Default | Meaning |
|---|---|---|
| `name` | | The UA's name in the log. |
| `transport` | `"udp"` | `"udp"`, `"tcp"` or `"tls"` (see [TCP and TLS](#tcp-and-tls)). |
| `bind` | a free port | The local address: `"ip:port"`, `":port"` or `"ip"`. |
| `remote` | none | Where requests go: `"ip[:port]"`, with port 5060 by default, or 5061 over TLS. |
| `rtp_port` | a free even port | The RTP port. RTCP takes the next one. |
| `auto_options` | `true` | Answer OPTIONS pings outside calls (see [Behavior](#behavior)). |
| `auto_retransmit` | `true` | Handle [retransmissions](#retransmissions). |
| `t1`, `t2` | 500, 4000 | The retransmission timers T1 and T2. `t2` is at least `t1`. |
| `tls` | none | A table of TLS options (see below). |

| Call | What it does |
|---|---|
| `a.name`, `a.local_ip`, `a.local_port`, `a.remote_ip`, `a.remote_port`, `a.rtp_port`, `a.call_id`, `a.tag` | The UA's values, also usable in templates. |
| `a:new_call()` | Starts a new call: a new Call-ID and tag. |

**`tls`** goes with `transport = "tls"`:

```lua
local alice = ua {
  name = "alice", transport = "tls", bind = ":5061", remote = "10.0.0.2",   -- port 5061
  tls = { ca = "roots.pem", server_name = "sbc.example.net" },
}
```

| Option | Default | Meaning |
|---|---|---|
| `server_name` | the IP the UA connects to | The name the SUT's certificate must be for, also sent to the SUT. |
| `ca` | the system's CAs | A PEM file with the CAs that may have issued it. |
| `verify` | `true` | `false` accepts any certificate. |
| `cert`, `key` | a self-signed certificate | PEM files with the UA's certificate, followed by any intermediate ones, and its key. |

Relative paths start at the scenario's directory.


### Sending

| Call | What it does |
|---|---|
| `a:send(tpl [, vars [, {raw, to}]])` | Expands a template, sends it and returns the sent message. |
| `a:render(tpl [, vars])` | Builds an editable message without sending it. |
| `a:send(m [, nil, {raw, to}])` | Sends an edited message and returns the sent copy. The `nil` stands for the variables. |
| `a:reply(req, code [, opts])` | Answers a request. |
| `a:cancel(invite [, opts])` | Cancels an INVITE. |
| `a:ack(invite, resp [, opts])` | Acknowledges the final response to an INVITE. |
| `a:prack(resp [, opts])` | Acknowledges a reliable provisional response. |
| `a:bye(m [, opts])`, `a:reinvite(m [, opts])` | Sends a BYE or a re-INVITE in a dialog. |
| `a:challenge(req [, {code, realm, algorithm}])` | Answers a request with a digest challenge, and returns it. |
| `a:register{ user, password, domain, expires, timeout, to, headers, remove }` | Registers, answering a 401 or 407, and returns the 200. |

**Templates.** A name in `{{...}}` is looked up in the variables table, then in the UA's values, then in the Lua globals. Lua locals are not visible: pass them, as in `alice:send(tpl, { ok = ok })`. A header line that expands to nothing is dropped, so `{{ok:route_set()}}` can stand alone on a line even without a route set. `{{"{{"}}` writes a literal `{{`.

**Options of `send`.** `raw = true` sends the expanded text, or the edited message, exactly as it is: Content-Length and line endings are not fixed, so a `[[...]]` text goes with LF instead of CRLF. The call returns nothing when the text is not valid SIP. `to` is another destination.

**Options of the other calls.** `reply`, `cancel`, `ack`, `prack`, `bye` and `reinvite` take these:

| Option | Meaning |
|---|---|
| `headers` | A table `{Name = value}`, or text with one header per line (a template, kept in order). Each header replaces any header of the same name. |
| `remove` | A list of header names, such as `{"Record-Route"}`. |
| `sdp` | The body, as an SDP object or a template. |
| `body`, `content_type` | The body, as a string, and its optional type. Use either `sdp` or `body`. |
| `reason` | The reason phrase (`reply` only). |
| `to` | Another destination (all but `reply`). |

**`bye` and `reinvite`** find the confirmed dialog by the Call-ID and both tags of `m`. The initial INVITE also works if exactly one fork answered with a 2xx. The request goes to the other side's latest Contact through the route set, with the UA's next CSeq. A re-INVITE carries the UA's Contact, and its offer goes in `sdp`.

**`prack`** answers a response to the UA's own INVITE or re-INVITE. It names the response in RAck and uses its Contact. For a re-INVITE, it keeps the established route set.

**`challenge`** sends a 401 for a REGISTER and a 407 for other requests, unless `code` says otherwise. `realm` defaults to the host of the Request-URI, and `algorithm` to `"MD5"` (or `"SHA-256"`, `"SHA-512-256"`). The challenge offers qop auth. ACK and CANCEL are never challenged.

**`register`** needs a `user`. `domain` defaults to the SUT's IP, `expires` to 3600 seconds and `timeout` to 5000. `expires = 0` unregisters.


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


### SDP

| Call | What it does |
|---|---|
| `sdp.parse(text)` | Reads an SDP. |
| `sdp.answer(offer, {ip, port})` | Builds the answer to an offer. |
| `s:get(type)`, `s:set(type, value)`, `s:add(line)`, `s.media[i]` | Reads and edits lines, as in `s:get("c")`. |
| `md:get`, `md:set`, `md:add`, `md:set_attr(name [, value])`, `md:remove_attr(name)`, `md.port`, `md.kind` | Reads and edits one media section. |

`sdp.answer` accepts the first audio stream with a non-zero port and PCMA or PCMU, and prefers PCMA on that stream. It includes telephone-event when offered, and declines the other streams.

Setting a direction with `set_attr` replaces any `sendrecv`, `sendonly`, `recvonly` or `inactive` already in the section.


### RTP

| Call | What it does |
|---|---|
| `a.rtp:start{ ... }` | Starts sending. Called again, it changes the destination, the codec, `send` and the RTCP reports. |
| `a.rtp:stop()` | Stops sending. Receiving and counting continue. |
| `a.rtp:dtmf(digits [, {duration, pause}])` | Sends DTMF digits. |
| `a.rtp:stats()` | Returns what was sent and received. |

**`start`** takes these options. Only `remote_sdp` is required.

| Option | Default | Meaning |
|---|---|---|
| `remote_sdp` | | The other side's SDP, which gives the destination. |
| `local_sdp` | none | The UA's own SDP, to select the stream both sides accepted. |
| `codec` | PCMA, then PCMU | Requires a codec: `8` (PCMA) or `0` (PCMU), as a number or a string. |
| `send` | `"silence"` | What to send (see below). |
| `rtcp` | `false` | Send [RTCP](#rtcp) reports. |
| `rtcp_interval` | 5000 | The time between reports, at least 20. Requires `rtcp`. |

Without `local_sdp`, `start` selects the same audio stream as `sdp.answer`. With it, `start` pairs the media sections of both SDPs by position and selects the first enabled audio stream with a common codec.

**`send`** takes one of these:

| Value | What is sent |
|---|---|
| `"silence"`, `"tone"` | G.711 silence or a 1 kHz tone, in 20 ms packets. |
| `"echo"` | Each datagram that reaches the RTP port, RTP or not, unchanged and as it arrives, to the RTP destination. Each one that reaches the RTCP port goes to the RTCP destination. |
| a `.wav` file | Its samples in the selected codec, then silence. The file is 8 kHz mono, in 16-bit PCM, A-law or mu-law. |
| a `.pcap` or `.pcapng` file | Every UDP datagram in it as it is, each at its time after the first, and nothing in between or after. All go from the RTP port to the RTP destination, with their own payload types, SSRC and sequence numbers. |

A relative path starts at the scenario's directory. A file that cannot be read, or another format, raises a script error.

A file keeps its own clock from the `start` that begins it. What comes due while the stream is stopped is skipped, and so is a WAV frame due during DTMF. A `start` with the same file resumes it at the current time; after a `start` with another `send`, the file starts over.

**`dtmf`** sends `0`-`9`, `*`, `#` and `A`-`D` as RFC 4733 events, and returns once they are sent. `duration` (20 to 8000) and `pause` (at least 40) default to 100. The stream must be sending `"silence"`, `"tone"` or a WAV file, to an SDP with telephone-event.

**`stats`** returns a table:

| Field | Meaning |
|---|---|
| `sent` | What the UA sent from its RTP port, echoed and replayed datagrams included, except the RTCP that `rtcp.sent` counts. |
| `received` | RTP packets received. |
| `audible` | PCMA and PCMU packets received that carry sound, not silence or faint noise (more than 50 dB below the maximum level). `audible > 0` fails when nothing arrives, or only silence. |
| `lost` | RTP packets lost, counted per source. |
| `src` | The source of the last RTP packet, nil until one arrives. |
| `payload_types` | RTP packets received per payload type: `payload_types[8]` counts PCMA. A type that never arrived counts as 0. |
| `digits` | The DTMF digits received, such as `"12#"`. |
| `rtcp` | What RTCP reported (see [below](#rtcp)). |

`digits` lists the digits in arrival order, each event once per source and RTP timestamp. An event counts from its first valid packet, even if its end never arrives. It must use the telephone-event payload type of the SDP passed to `start`: events received before `start`, or under another payload type, count in `payload_types` only.


### RTCP

A UA always reads the RTCP that reaches its RTCP port. It sends reports only with `rtcp = true` on `start`.

**When.** The first report goes out one `rtcp_interval` after `start`. Reports continue until the file ends, after `rtp:stop` too, and the last one carries a BYE. A later `start` without `rtcp` stops them, with no BYE.

**What.** A report is about the stream the UA sent last: its own or, during a replay, the source of the file's latest RTP packet, by its SSRC. It is an SR if that stream sent RTP since the last report, else an RR. It holds a block per source received since the last report, and the CNAME `name@local_ip`.

**Where.** Reports go to the port and address of `a=rtcp` in `remote_sdp`, else to the RTP port + 1. When the UA sends reports or echoes RTCP, `start` fails on an `a=rtcp` other than a port with an optional `IN IP4` address.

**rtcp-mux.** RTCP shares the RTP port when the audio sections that `start` selects carry `a=rtcp-mux` in both `remote_sdp` and `local_sdp`. Otherwise, or without `local_sdp`, RTCP that reaches the RTP port counts as RTP, among `payload_types` 72 to 76. `sdp.answer` leaves `a=rtcp-mux` out: add it to the answer to accept it.

An echo sends no report of its own, so `rtcp` does not go with `send = "echo"`.

**`stats().rtcp`** is a table. `sender`, `report` and `cname` are nil until one arrives.

| Field | Meaning |
|---|---|
| `received` | Valid compound packets received. |
| `sent` | The UA's reports, and what an echo or a replay sent as RTCP: from the RTCP port, or with rtcp-mux from the RTP port with an RTCP packet type. |
| `sender` | `{packets, octets}` from the latest SR. |
| `report` | `{fraction_lost, lost, highest_seq, jitter, rtt}` from the latest report block about a stream the UA sends, its own or a replayed one. `fraction_lost` goes from 0 to 1. `jitter` and `rtt` are in milliseconds, and `rtt` is nil until the block answers an SR of the UA. |
| `cname` | The latest SDES CNAME. |
| `bye` | `true` once a BYE arrived. |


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


### Lua libraries

Scripts can also use Lua's standard libraries, such as `io` to read data files and `os` to run commands.

`require` loads Lua modules (not C modules) from `package.path`. By default the path starts with `./?.lua`: the directory siptwin runs from, not the script's. The `LUA_PATH` environment variable replaces it, with `;;` standing for the default.

To load modules from a directory next to the script, set the path at the top of each file, since each file starts with a new Lua state:

```lua
local dir = debug.getinfo(1, "S").source:match("^(.*/)") or "./"
package.path = dir .. "lib/?.lua;" .. package.path
local helpers = require "helpers"   -- lib/helpers.lua
```


## Limits

- **Transport:** IPv4 only. `gen` reads SIP over UDP only.
- **TLS:** version 1.2 or later, and on 1.2 an ECDHE cipher. A certificate is checked for a DNS name or an IP, not for a `sip:` URI or a Common Name. No SIPS URIs.
- **Media:** PCMA and PCMU only. WAV files are 8 kHz mono.
- **SDP:** a multipart body is not read as SDP.
- **RTCP:** no extended reports, feedback or reduced-size packets.
- **Digest:** no `-sess` algorithms, auth-int or AKA.
- **Routing:** loose routers only.
- **`gen`:** BYE, PRACK and re-INVITE are written as templates. Values that a B2BUA copies from one leg to the other stay as captured.


## License

[Apache-2.0](LICENSE)
