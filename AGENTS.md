# Working on siptwin

siptwin is a Go command-line tool for functional SIP tests. It plays the user
agents (UAs) around a system under test (SUT). Each Lua file is one test.
`run` executes those files in order. `gen` turns a capture of one call with
one or two legs into an editable Lua scenario. The current scope is SIP
over UDP, TCP or TLS and IPv4, with G.711 media, RTCP and RFC 4733
telephone events.

Keep the code and the generated Lua simple enough to read alongside a SIP
trace. A scenario author must be able to reuse a received value, edit any
header or SDP line, and deliberately send unusual messages.

[Build and verify](#build-and-verify) · [Packages](#where-changes-belong) ·
[Style](#code-and-docs-style) · [Runtime](#running-scenarios) · [SIP](#sip-behavior-to-preserve) ·
[Media](#sdp-and-rtp) · [Generator](#generating-scenarios) ·
[Tests](#testing-conventions) · [Limits](#current-limits)

## Working in this repository

- Before adding a feature, answer three questions concretely: which real SUT
  behavior it lets a test check, whether the existing Lua API can already
  express it clearly, and whether the benefit justifies the cost of code,
  docs and maintenance. SIPp support alone is no reason. The scenarios in
  `local/` and `examples/` are not representative of real use, so their uses
  of a feature are no evidence.
- Start with the relevant package and its tests. Fix shared protocol behavior
  in one place so handwritten and generated scenarios agree.
- Commit tests for features only: a Lua API, a `gen` behavior or a runtime
  mechanism. For a new option, cover its default, an explicit value and
  invalid input. Check what the script observes, including whether it
  continues and which result it reports. Verify a bug fix with a temporary
  test or a before-and-after comparison, then delete it. Do not test the
  behavior of dependencies.
- Keep the [CLI](README.md#command-line) and
  [Lua API reference](README.md#api-reference) in sync with public behavior.
  See [examples/call.lua](examples/call.lua) for the full call flow and
  [examples/inject.lua](examples/inject.lua) for message editing. Keep examples
  runnable on loopback without an external SUT.
- Use synthetic data. Never commit customer captures or their identifying
  details. Generated Lua, verbose logs, SIP headers and SDP can all contain
  addresses, phone numbers and credentials, and the media files of `gen -m`
  hold the captured voice. `local/` holds SUT configurations, their
  scenarios and notes, and is ignored for that reason.

### Build and verify

Run commands from the module root. Use the Go version specified in
[go.mod](go.mod). The full check also needs `gosec` on `PATH` and tests
need local UDP sockets.

| Command | Purpose |
| --- | --- |
| `make build` | Build `cmd/bin/siptwin`. The binary directory is ignored. |
| `make test` | Run `go test ./...`. |
| `go test -count=1 -run TestExpectNone ./internal/runner` | Run a focused Lua regression test and its related cases. |
| `go test -race -count=1 ./internal/ua ./internal/runner` | Check concurrent SIP and script behavior. |
| `go test -count=1 ./internal/gen` | Check emitted Lua and replay it against the other side of a call. |
| `make examples` | Build and run all `examples/*.lua` through the CLI. |
| `make check` | Run `go vet`, check `gofmt`, run `gosec` and run `go test -race -count=1 ./...`. |

Format changed Go files with `gofmt -w`. Run focused tests while working and
`make check` before handing off code changes. See the [Makefile](Makefile)
for the exact commands. To exercise one scenario after building, run
`cmd/bin/siptwin run -v answer=early examples/branch.lua`.

### Where changes belong

| Path | Responsibility |
| --- | --- |
| [cmd/siptwin](cmd/siptwin) | Subcommands, flags, variables, signals, output paths, summary and exit codes |
| [internal/runner](internal/runner) | Lua state per file, results, log formatting and Call-IDs from prior files |
| [internal/script](internal/script) | Lua bindings, option validation, templates, checks and registration |
| [internal/ua](internal/ua) | UDP, TCP and TLS transports, inbox, expectations, automatic replies, retransmissions, dialog requests and call cleanup |
| [internal/sip](internal/sip) | Message parsing and editing, transaction keys, request and response builders, digest and duplicate detection |
| [internal/sdp](internal/sdp) | Ordered SDP lines, media selection, directions and answers |
| [internal/rtp](internal/rtp) | RTP and RTCP sockets, G.711, DTMF, RTCP reports and receive statistics |
| [internal/capture](internal/capture) | Reading pcap and pcapng, IPv4 reassembly and writing pcap |
| [internal/gen](internal/gen) | Capture filtering, UA roles, message matching, value substitution, media and Lua output |

Keep `sip`, `sdp` and `rtp` limited to the standard library. Use `pflag`
for the CLI, `gopher-lua` for scenarios and the pure Go `gopacket` packages
for capture. Avoid `gopacket/pcap`, which requires cgo and libpcap.
Pass capture and logging through `Tap` and `OnEvent` so the transport
stays independent of the writers.

### Code and docs style

- Write comments in plain ASCII, including those `gen` writes into
  scenarios: `->` rather than an arrow, `section 8.2.6` rather than a
  section sign. `grep -rnP '[^\x00-\x7F]' --include='*.go' --include='*.lua' .`
  lists the exceptions, which should be test data only.
- Give packages, types, functions and tests doc comments in the style of
  the file. Leave out inline remarks that restate a line or justify where
  it sits.
- Fix a `go vet` or `gosec` warning by removing its cause. When the flagged
  code is provably safe, add `// #nosec Gxxx -- reason`, as for the MD5
  import in [digest.go](internal/sip/digest.go). Never add unreachable code
  or code that exists only for a linter.
- Write the README in a neutral voice, without "you" or "we", and with SIP
  terms such as UA. Keep its title, `siptwin - SIPp reinvented`. Cite an
  RFC where it names a format, such as RFC 4733 events.
- Write one-line commit messages: a package, `fix` or `refactor`, then a
  verb in the third person, with `&` between items, as in
  `rtp: adds received PT & dtmf digits to stats`.

## Running scenarios

The [CLI](README.md#command-line), [API reference](README.md#api-reference)
and [behavior](README.md#behavior) describe the public contract and defaults.

- Keep the subcommand switch, separate `pflag.FlagSet` values and interspersed
  flags. Top-level `-v` prints the version. Load `--vars` before subcommand
  `-v`, skip blank and comment lines, split on the first `=`, trim each side
  and let later string values win. Protect inputs from `--pcap`, `gen -o`
  and the media files of `gen -m`, including hard links and symlinks.
- Reuse one `runner.Runner`. Give each file a fresh Lua state and `script.Env`.
  Only the script goroutine accesses Lua. Keep calls blocking. Return and
  print a result for each file, including unreadable files, then a summary.
  Exit 0 for PASS, 1 for FAIL or 2 for ERROR, interruption or unrun files.
- Record failures at the calling Lua line. Checks continue. `fail` and failed
  waits stop the file through `Env.failNow` with a private stop value distinct
  from Lua errors. Propagate signals and the whole-run timeout to Lua, waits,
  `sleep` and DTMF. Read the context result before cleanup so a later timeout
  cannot hide a failure. Report `interrupted` or `run timeout` and count unrun files.

### Lua options and templates

- Use `maxArgs` except for `log` and validate named options with `checkOptions`
  and the typed helpers in [env.go](internal/script/env.go). Keep defaults in
  the bindings. Allow trailing `nil`, finite numeric strings and whole numbers
  for integers. Require actual booleans. Use `lookupStringOption` when an empty
  string differs from omission. Distinguish unknown fields from known nil fields.
  Waits and `m.time` use milliseconds, REGISTER expiry uses seconds.
- Compile each `{{ expression }}` once per file. Resolve explicit variables,
  UA built-ins, then globals. Pass locals explicitly because Lua debug names
  can be stale. Generate one branch per render. Report unknown names and nil
  results with the expression and script location.
- Split at the first blank line before expansion. Drop empty expanded header
  lines, use CRLF and one separator, normalize SDP line endings, preserve
  other body bytes and recompute Content-Length in bytes. Raw template sends
  expand expressions and send verbatim, even for malformed SIP.
- `render` builds an editable message. `send` returns the sent copy. Share
  `applyOptions` across reply, request helpers and registration. Apply headers
  in text order or sorted table order, removals, one body option if supported,
  then Content-Length. Reading `m.sdp` parses a fresh copy. Assign it back to edit.
- Keep substring checks separate from Lua patterns. Malformed patterns raise
  ERROR. Compare whole body lines after stripping line endings and trailing
  spaces or tabs. Include the message summary and observed value in diagnostics.

## SIP behavior to preserve

### Messages and dialogs

- `sip.Parse` enforces Content-Length on receipt. `sip.ParseText` keeps the
  full handwritten body. `sip.ReadMessage` splits a stream by Content-Length
  and returns the bytes as received, line ends between messages included.
  Keep `Header.Raw` intact until edited and accessors free of side effects.
  Clone messages and datagrams retained for later use.
- Use `CanonicalName` for compact and case-insensitive names. Split Via,
  Contact, Route and Record-Route outside quotes and angle brackets. Preserve
  original lines in `m:copy`. Distinguish header and URI parameters, missing
  parameters and flags without values.
- Use `sip.TxKey` in the UA and generator for Call-ID, CSeq number and method,
  and top Via branch. Match dialogs and forks by Call-ID and both tags.
- `NewResponse` copies Via, From, To, Call-ID and CSeq. Add a missing To tag
  except on 100. For INVITE 101-299 copy Record-Route and let `NewReply` add
  Contact. Derive body headers from the response body.
- CANCEL and failure ACK reuse the INVITE transaction, URI, top Via, routes,
  parties and CSeq number. ACK takes the response's To. For 2xx use a fresh
  branch, remote Contact, dialog route set and the INVITE's credentials.
- Share `UA.DialogRequest` and `sip.NewInDialog` behavior with cleanup. Use the
  latest remote Contact and one above the highest local CSeq. A re-INVITE
  carries the local Contact. Reverse Record-Route on received responses and
  keep request order. Treat every proxy as a loose router.
- PRACK answers a reliable provisional response to the UA's own INVITE.
  Match RSeq and CSeq in RAck (RFC 3262 section 7.2). Use the early route
  set for an initial INVITE. Keep established routes for ACK and PRACK of
  a re-INVITE from either side.

### Receiving and waiting

- Use one transport, reader and ordered inbox per UA: an unconnected IPv4
  UDP socket, or a TCP listener with the connections of both sides.
  Advertise the explicit bind IP, then the route to `remote`, then loopback.
  Send requests to `remote` regardless of URI or Route and responses to the
  known request source. Honor explicit `to` overrides.
- Over TCP and TLS, `Send` opens a missing connection before it takes the
  capture lock, within 5 s and the script's context, handshake included.
  Repeats and automatic replies use open connections only. Each connection
  has a goroutine that feeds the UA's reader. A close by the SUT is logged
  and never ends a wait. After a framing or write error close the
  connection. Capture and log a message cut short, even by the UA's own
  close.
- TLS wraps the connections of the TCP transport. Verify the SUT's
  certificate unless `verify = false`. Always send the UA's own when asked,
  whatever CAs the SUT names, so that the SUT decides. Make a self-signed
  one for a UA without `cert`.
- A failed `Send` is FAIL over every transport.
- Capture before filtering. Ignore CRLF keepalives, log and drop malformed
  SIP, handle retransmissions and automatic replies, then queue messages
  with source and receive time. A full inbox must allow shutdown.
- On dequeue ignore prior files' Call-IDs. Accept known IDs and new untagged
  requests except unknown CANCEL. Remember transactions and track calls
  even for skipped and unexpected messages.
- Match alternatives before `skip`. Only responses use the `method` filter.
  Skipping 101-199 with `Require: 100rel` fails. A timeout always fails.
  Both waits inspect the initial queue even at zero. Strays and skips never
  extend the deadline.

### Automatic behavior and cleanup

- Keep [automatic OPTIONS answers](internal/ua/answer.go) and
  [retransmissions](internal/ua/retransmit.go) running while Lua sleeps.
  Bypass the inbox for automatic replies. Follow the [documented rules](README.md#behavior)
  for repeat intervals. Requests within a dialog always reach the script.
- Share `sip.DupFilter` with capture extraction. Match identical bytes from
  one source. Include the peer in response cache keys. In automatic mode
  warn, resend the cached response or ACK and drop the duplicate. Otherwise
  expose `m.retransmission` without advancing call state.
- Over TCP and TLS repeat only a 2xx to an INVITE and a reliable provisional
  response.
- Register repeats before writing. Repeat original bytes. Match ACK by
  dialog and CSeq, adding the branch for non-2xx. Never schedule ACK. Stop
  all repeats on close or after 64 times T1.
- The script owns call tracking, dialog Contacts included: track what the UA
  sends and what the script takes. Synchronize retransmission state, logging
  and capture. Keep both Contacts per fork through successful re-INVITE and
  UPDATE. Preserve SIP send order, actual timestamps and visibility of
  skipped, stray, repeated and automatic traffic. Check capture `Close` for
  earlier write errors.
- On FAIL or ERROR, `Env.Hangup` runs UAs concurrently under one independent
  one-second deadline. Drain queued messages first. Answer outstanding BYE
  and CANCEL with 200, and wait for the ACK of a failure response to an
  INVITE the UA received. Follow [cleanup behavior](README.md#behavior),
  including ACK before BYE for every fork, the SUT's ACK of the UA's 2xx
  before its BYE until the deadline, re-INVITE final or 2xx crossing
  CANCEL.
- Leave hangup to the script on PASS. Always remember Call-IDs, close SIP and
  RTP sockets and stop their goroutines before the next file.

### Registration and digest

- Reuse a separate registration Call-ID and From tag per UA. Advance CSeq
  and branch on every send. Match the transaction after header edits and
  skip lower REGISTER CSeqs on the same Call-ID without extending the wait.
  Leave registrations alone during cleanup.
- Retry once after a challenge. Missing password or unsupported challenge
  raises ERROR. Refusal, unexpected replies and timeout are FAIL.
- Keep Digest in [digest.go](internal/sip/digest.go). Answer 401 with
  Authorization and 407 with Proxy-Authorization. Choose the first supported
  challenge in wire order and replace only Digest credentials in that header
  for the same realm. Prefer qop auth. Without qop omit it for MD5 and use
  auth for SHA. Skip unsupported algorithms and auth-int alone.
- `challenge` offers a fresh nonce and qop auth. Reject ACK, CANCEL and realms
  containing quotes, backslashes or line breaks. `Verify` finds the challenge by
  its nonce. With qop require
  eight lower-case hex digits for nc. Compute over the credentials' URI.
  Never log whole credentials in errors. A failed `check_auth` continues.

## SDP and RTP

- Preserve SDP order and unknown lines. `s:set` changes every matching line.
  Scope media edits to their section and replace prior direction attributes.
- Use `SDP.AudioWith` for answers, RTP and generation. Pair sections by
  position and prefer PCMA over PCMU on the first enabled common G.711
  stream. Media-level direction and connection override session defaults.
  Mirror direction, retain telephone-event and decline other streams at
  port zero. Unavailable audio or codec is FAIL. An invalid codec is ERROR.
- Bind an unconnected RTP socket per UA, on a free even port by default,
  and RTCP on the next port. Keep the readers and ticker for the session
  lifetime and guard state and statistics with the mutex. Receive before
  start and after stop. Repeated starts update destinations, payload
  types, mode and reports.
- Send silence, a 1 kHz tone or a WAV file in 20 ms frames of 160
  samples, or replay a pcap. Read files from the scenario's directory when
  relative and raise ERROR on any other format. Play 8 kHz mono WAV
  (16-bit PCM, A-law or mu-law) in the selected codec, then silence.
  Replay every UDP datagram of a pcap from the RTP port as it is, each at
  its time after the first, nothing in between or after, with DTMF
  refused. A file keeps its clock from its first start: skip
  what comes due while stopped and WAV frames due during a digit, and
  resume at the current time on a repeated start with the same file. An
  echo sends each datagram received on either port whole and unchanged as
  it arrives, RTP or not, to the started RTP or RTCP destination, and
  nothing else. Count echoed and replayed datagrams as RTCP where a
  received one would be, else in `sent`. Only RTP counts in the RTP
  receive statistics. Count loss per SSRC and every payload type,
  returning zero for unseen types.
- Read RTCP on its port, and on the RTP port by the second octet (RFC 5761
  section 4) only when the selected sections of both SDPs carry
  `a=rtcp-mux`. Check compound packets as in RFC 3550 appendix A.2; an
  invalid one counts nowhere. With `rtcp`, report every interval from one
  interval after start until close for the stream sent last: the own one,
  or the SSRC of the latest replayed RTP with what the replay sent of it
  and a clock that follows its audio, not its telephone-events. Send an SR
  only after that stream sent RTP since the last report, with the RTP time
  of its NTP time, a block per SSRC received since the last report with
  A.3 loss, A.8 jitter, LSR and DLSR, the CNAME in every compound packet,
  and a BYE at close. Read blocks about either stream. Send to `a=rtcp`
  (RFC 3605), else the RTP port + 1, or the RTP destination with mux.
  Fail on a malformed `a=rtcp` only when reports or an echo use it.
- DTMF blocks until the last packet or cancellation. Follow the [RTP API](README.md#api-reference)
  for modes and timing. Events replace audio on the same sequence, with a
  fixed timestamp per digit, increasing duration and three end packets.
  The repeats occupy the first 40 ms of the pause. Advance the audio clock.
  Decode only the configured type and count each event once per SSRC and
  timestamp, in arrival order.

## Generating scenarios

Follow [Start from a real call](README.md#start-from-a-real-call) and use one
capture point. Keep Lua readable alongside the trace, editable and
deterministic. Add no inference of relationships between messages beyond
the rules below: a literal the author can edit beats a guessed reference.

1. Read pcap or pcapng with Ethernet, VLAN, Linux SLL/SLL2 or NULL. Reassemble
   IPv4, retain frames and times and filter non-SIP, duplicates and Call-IDs
   without INVITE.
2. In [roles.go](internal/gen/roles.go) keep SUT crossings, list skipped
   frames, assign A and B by first appearance and preserve each remote.
   Reject no crossings or a third endpoint. Resolve the vars `sa` or `sb`,
   then `sut`, then the captured address.
3. Match opposite directions by transaction. Qualify response waits by CSeq
   method. Emit live `reply` calls with differences from `sip.NewReply`,
   including removals. Use `ack` and `cancel` only when URI and builder headers
   match. Preserve unusual messages as explicit templates.
4. In [dataflow.go](internal/gen/dataflow.go) use only earlier messages of
   this UA. Prefer its own identifiers and original branches. Follow live
   dialog values and echoed request headers. Keep settings literal. Rewrite
   complete addresses before bare IPs. For a shared IP use local for Via,
   Contact and SDP, remote for URI, To and Route. Map SDP connections to
   `local_ip` and nonzero audio ports to `rtp_port`.
5. For each unique Digest credential use the newest matching received 401
   or 407 by `sip.AuthorizedRealm`. Emit `render`, `authorize` with captured
   username and `vars.password`, then `send`. Preserve unmatched and repeated
   same-realm credentials, ACK and CANCEL credentials and outgoing challenges
   literally, including addresses.
6. Sleep before outgoing gaps over 50 ms. Use twice the incoming gap only
   when above 5000 ms. Follow offer/answer, including early media, late offers,
   hold and resume. Stop on disabled audio, BYE or cancelled or failed initial
   INVITE. Ignore SDP on 300 and above. Failed re-INVITEs keep existing media.
   With `-m`, write the datagrams each UA sent from an audio address of its
   own SDP, from its first `rtp:start` on and without multiplexed RTCP
   (`rtp.IsRTCP`), to `<base>_<ua>_rtp.pcap` beside `<base>.lua`, and send
   it by that name in every `rtp:start` of that UA.
   Otherwise send silence.
7. Emit deterministic frame order, integer milliseconds, capture basename and
   step comments. Name only referenced messages. Escape captured `{{` and
   choose safe Lua long brackets. End with `expect_none(500)` on the first
   UA and `expect_none(0)` on the others, which still see what was queued
   during that wait. Leave content checks to the author.

## Testing conventions

- Bind tests to `127.0.0.1:0` so packages can run in parallel. Use
  `t.TempDir()` for scripts and captures. Keep negative waits short and
  bounded. Use small `ua.Options.T1` and `T2` values in retransmission tests.
- Assert stable fields and relationships between generated IDs. Ignore
  changing clock columns in log checks. Use synthetic SIP examples such
  as those in RFC 3665 and RFC 4475. Test header edits and byte preservation
  together. Use known answers for digest tests, such as the vectors in
  RFC 7616 section 3.9.1.
- Exercise Lua changes through `runLua` and `wantStatus` in
  [runner_test.go](internal/runner/runner_test.go). Check the diagnostic
  as well as PASS, FAIL or ERROR. `TestExamples` runs every example.
  Test CLI flags, exit codes and file protection in `cmd/siptwin`.
- For reader changes, exercise both receipt and absence of messages, queued
  traffic, cancellation and close. Use a plain UDP peer to inspect repeats.
  For RTP changes, check actual packet fields, timing and statistics across
  source changes.
- Build capture fixtures from Go ladders in
  [ladders_test.go](internal/gen/ladders_test.go). `TestGenerate` checks
  meaningful fragments and compiles the Lua. `TestReplay` runs the generated
  test and its twin on loopback, captures the traffic and compares direction,
  method or status and CSeq per leg. The authenticated call also checks
  the retained and regenerated credentials. It is skipped with `-short`.

## Current limits

Multipart SDP and codecs beyond PCMA and PCMU are unsupported, and WAV
files are 8 kHz mono. A replayed pcap keeps its payload types, SSRC and
sequence numbers, so the call must negotiate the captured codecs. RTCP has
no XR (RFC 3611), feedback (RFC 4585), reduced size (RFC 5506) or random
spread of the interval. Digest has no `-sess` algorithms, auth-int or AKA.
The request builders take every proxy for a loose router: strict routing
(RFC 3261 section 12.2.1.1) is unsupported. `gen` writes BYE, PRACK and
re-INVITE as templates and follows values within each UA only: values a
B2BUA copies across legs stay literal. It reads SIP over UDP only.

A possible extension is WebSocket. Load testing, a terminal
UI and SIPp XML migration are outside the functional testing scope. Also out
of scope: IPv6, codecs beyond G.711, Digest `-sess`, auth-int and AKA, a
built-in responder, a handler for unexpected requests outside a call,
optional waits in `expect`, automatic answers within a call (session timer
negotiation included), data flow across legs, the dialog helpers in
generated scenarios, SIPp-style trace files, a retransmission cap,
simulated packet loss and `gen -v`.
