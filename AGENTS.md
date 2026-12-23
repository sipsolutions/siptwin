# Working on siptwin

siptwin is a Go command-line tool for functional SIP tests. It plays the user
agents (UAs) around a system under test (SUT). Each Lua file is one test.
`run` executes those files in order. `gen` turns a capture of one call with
one or two legs into an editable Lua scenario. The current scope is SIP
over UDP and IPv4 with G.711 media and RFC 4733 telephone events.

Keep the code and the generated Lua simple enough to read alongside a SIP
trace. A scenario author must be able to reuse a received value, edit any
header or SDP line, and deliberately send unusual messages.

[Build and verify](#build-and-verify) · [Packages](#where-changes-belong) ·
[Style](#code-and-docs-style) · [Runtime](#running-scenarios) · [SIP](#sip-behavior-to-preserve) ·
[Media](#sdp-and-rtp) · [Generator](#generating-scenarios) ·
[Tests](#testing-conventions) · [Limits](#current-limits)

## Working in this repository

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
  addresses, phone numbers and credentials. `local/` holds SUT configurations,
  their scenarios and notes, and is ignored for that reason.

### Build and verify

Run commands from the module root. Use the Go version specified in
[go.mod](go.mod). The full check also needs `gosec` on `PATH` and tests
need local UDP sockets.

| Command | Purpose |
| --- | --- |
| `make build` | Build `cmd/bin/siptwin`. The binary directory is ignored. |
| `make test` | Run `go test ./...`. |
| `go test -count=1 -run TestOptionalExpect ./internal/runner` | Run a focused Lua regression test and its related cases. |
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
| [internal/ua](internal/ua) | UDP transport, inbox, expectations, automatic replies, retransmissions, dialog requests and call cleanup |
| [internal/sip](internal/sip) | Message parsing and editing, transaction keys, request and response builders, digest and duplicate detection |
| [internal/sdp](internal/sdp) | Ordered SDP lines, media selection, directions and answers |
| [internal/rtp](internal/rtp) | RTP socket, G.711, DTMF and receive statistics |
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

### CLI and results

- Keep the subcommand switch and a separate `pflag.FlagSet` for each command.
  Flags may be interspersed with files. Top-level `-v` prints the version.
  Within a subcommand, repeatable `-v key=value` sets variables.
- `run` loads `--vars` first, skipping blank and comment lines. Split on the
  first `=`, trim both sides and let later `-v` values win. Lua `vars` holds
  strings. Protect inputs from being overwritten by `--pcap` or `gen -o`,
  including through hard links and symlinks.
- Reuse one `runner.Runner` for a run. `Run(ctx, file)` returns a `Result`,
  including for unreadable files. Each file gets a fresh Lua state and
  `script.Env`. Only the script goroutine may access Lua. Keep calls blocking
  so scenarios read in execution order.

| Outcome | Meaning | Exit code for the run |
| --- | --- | --- |
| PASS | All files passed. | 0 |
| FAIL | A scenario assertion or protocol expectation failed. | 1 if there were no errors |
| ERROR | Invalid CLI, file or script error, interruption or run timeout. | 2, also when files were left unrun |

Record failures with the calling Lua line. `check` and `check_*` log a
failure and continue. `fail` and failed waits stop the file through
`Env.failNow`. Keep the private stop value distinct from Lua errors.
Print results per file and a summary for the run.

`--timeout` is a Go duration for the whole run, with zero meaning unlimited.
Propagate the signal and timeout context to Lua and blocking operations,
including waits, `sleep` and `rtp:dtmf`. On cancellation report `interrupted`
or `run timeout`, count remaining files as unrun and close the capture.
Read the context result before cleanup so a timeout during cleanup cannot
hide the original failure.

### Lua options and templates

- Create a UA with `local a = ua { name = "alice", bind = "127.0.0.1:0" }`.
  Only `name` is required. `a:new_call()` changes the UA's Call-ID and tag.
  Lua waits use milliseconds and `m.time` uses Unix milliseconds. REGISTER
  expiry uses seconds.
- Validate named options with `checkOptions` and the typed helpers in
  [env.go](internal/script/env.go). Keep defaults in the bindings.
  Omitted or `nil` options select defaults. Numeric options accept finite
  numeric strings, and integer options require whole numbers. Use
  `lookupStringOption` when an empty string differs from omission.
- Require actual booleans. Lua treats `"false"` as true, so
  `optional = "false"` must raise ERROR. Unknown options and fields also
  raise ERROR. A known field can legitimately be `nil`, such as `m.status`
  on a request or `m.time` on an unsent message.
- Register every binding except `log` through `maxArgs`, so an argument
  it does not take raises ERROR. Lua drops it silently otherwise, as with
  `a:expect("BYE", { timeout = 10 })`. A trailing `nil` is allowed.
- Compile each `{{ expression }}` once per file. Resolve names in the table
  passed to `send` or `render`, then UA built-ins, then globals. Pass locals
  explicitly, as in `alice:send(tpl, { ok = ok })`. The Lua debug API can
  pair names with the wrong locals after a block ends. Generate one fresh
  `branch` per render. Report unknown names and nil results with the
  expression and script location.
- Split the template at the first blank line before expansion. Drop empty
  expanded header lines, use CRLF and one blank separator, normalize SDP
  line endings and preserve other body bytes. Recompute Content-Length in
  bytes. A `raw = true` template send expands expressions and sends the
  result verbatim, even for malformed SIP.
- `render` builds an editable message. `send` returns the sent SIP message.
  Share `applyOptions` across `reply`, `cancel`, `ack`, the dialog
  requests and `register`. Apply headers first (text in source order,
  table keys sorted), then removals, body options and Content-Length.
  Reading `m.sdp` parses a fresh copy. Assign it back with `m.sdp = s` to
  change the message.
- Keep `check_header` substring checks separate from `check_header_match`
  Lua patterns. Malformed patterns raise ERROR. Body checks compare whole
  lines after stripping line endings and trailing spaces or tabs. Include
  the message summary and observed value in diagnostics.

## SIP behavior to preserve

### Messages and transactions

- `sip.Parse` enforces Content-Length on received bytes. `sip.ParseText`
  keeps the full body for handwritten input. Preserve order, spelling,
  folding and spacing in `Header.Raw` until a header is edited. Keep
  accessors free of side effects. Clone messages and datagrams retained
  for cleanup or retransmission because Lua can edit the originals.
- Use `CanonicalName` for compact and case-insensitive header names. Split
  Via, Route, Record-Route and Contact at commas outside quotes and angle
  brackets. `m:copy` returns original lines. Distinguish header parameters
  from URI parameters, and a missing parameter from a flag with no value.
- Use `sip.TxKey` for transaction matching across the UA and generator. It
  includes Call-ID, CSeq number, CSeq method and top Via branch. Dialogs
  use Call-ID and both tags. Keep forks distinct.
- `NewResponse` copies Via, From, To, Call-ID and CSeq. Add a missing To tag
  except on 100. For INVITE responses 101–299, copy Record-Route and let
  `NewReply` add Contact. Derive body headers from the response body.
- CANCEL reuses the INVITE's Request-URI, top Via, Route, parties, Call-ID
  and CSeq number. An ACK to a non-2xx final follows the same transaction
  with the response's To. An ACK to a 2xx uses a fresh branch, the remote
  Contact, the dialog route set and the INVITE's credentials. Reverse
  Record-Route for received responses and retain its order for requests.
  A strict first route takes the Request-URI and puts the remote target
  in the last Route (RFC 3261 section 12.2.1.1). An ACK to a re-INVITE
  keeps the established route set.
- `bye`, `reinvite` and `prack` build on the call tracking used by
  cleanup (`UA.DialogRequest` and `sip.NewInDialog`). They find the dialog
  of a message the UA sent or took by both tags, and send to the SUT's
  latest Contact through the dialog route set, one above the highest
  local CSeq. A re-INVITE carries the UA's Contact of the dialog. A PRACK
  answers a reliable provisional response to the UA's own INVITE or
  re-INVITE and names its RSeq and CSeq in RAck (RFC 3262 section 7.2).
  Use the early route set for an initial INVITE and the established
  route set for a re-INVITE in either direction.

### Receiving and waiting

Each UA owns an unconnected IPv4 UDP socket, reader and ordered inbox.
Choose the advertised IP from an explicit bind, then the route to `remote`,
then loopback. Requests go to `remote` (default port 5060) regardless of
Request-URI or Route. Responses go to the request source when known.
Honor explicit `to` overrides where supported.

1. Capture datagrams before filtering. Ignore CRLF keepalives, log and drop
   malformed SIP, handle retransmissions and automatic replies, then queue
   the remaining messages with source and receive time. The reader must
   be able to exit even with a full inbox.
2. Filter strays when taking messages. Ignore Call-IDs from prior files.
   Accept known IDs and new untagged requests, except that an unknown
   CANCEL cannot start a call. Remember accepted transactions and track
   calls even if the script skips or rejects the message.
3. `expect` returns the first matching method or status among the alternatives.
   `method` constrains responses only. Match before applying `skip`. Skipping
   a 101–199 response with `Require: 100rel` fails because the peer needs
   PRACK. Any other unexpected message fails the file.
4. The default wait is 5000 ms. `optional = true` returns `nil` only on
   timeout. An unexpected message still fails and cancellation still
   interrupts the run. `expect_none(ms)` fails on any accepted message for
   this UA. Both waits inspect the initial queue even at zero timeout.
   Strays and skipped messages must never extend the deadline.

### Automatic behavior

The Lua defaults are `auto_options = true`, `auto_answer = false` and
`auto_retransmit = true`. The reader handles these even while the script
sleeps. Automatically answered messages bypass the inbox.

- `auto_options` answers out-of-dialog OPTIONS without a To tag with 200.
- `auto_answer` handles eligible INFO, NOTIFY, OPTIONS and UPDATE with 200
  in an active dialog. A matched 2xx to the initial INVITE opens the dialog.
  A final response to BYE ends it. Track both Contacts per fork, including
  successful target refreshes. Leave requests requiring
  unsupported extensions and UPDATE with SDP for the script.
- For automatic UPDATE, return the local Contact. Accept Session-Expires
  only with one valid interval of at least 90 seconds, peer support for
  `timer` and `refresher=uac` or no refresher. Keep the peer responsible
  for refreshes. See [answer.go](internal/ua/answer.go).
- Use `sip.DupFilter` in both runtime and capture extraction. A duplicate
  has identical bytes from the same source. In automatic mode, warn and
  drop copies after resending any cached response or ACK. Include the peer
  in the response cache key. With retransmission disabled, expose copies
  reaching the script as `m.retransmission` without advancing call state.
- Register retransmissions and dialog changes before the UDP write so a fast
  answer can find them. Retransmit the original bytes. Start at T1 (`t1`
  in `ua{}`, 500 ms) and double the interval. Stop repeating an INVITE on
  any response. For other requests, wait for a final response and repeat
  every T2 after a provisional one. For INVITE finals, wait for ACK. Cap
  the latter two intervals at T2 (`t2`, 4 s, never below T1). Repeat a
  reliable provisional response without a cap until the PRACK naming it
  by dialog and RAck, or a final response to the INVITE (RFC 3262
  section 3). Match ACK by dialog and CSeq number, adding the branch
  for non-2xx. Never schedule ACK itself. Stop all repeats on close or
  after 64 × T1.

### Cleanup and concurrency

The script owns call tracking. The reader and sender share synchronized
dialog and retransmission state. Keep log and capture writes synchronized.
Preserve SIP send order in capture even when a reply arrives immediately.
Use the actual send or receive time for `m.time` and the corresponding log
entry. Keep skipped, stray, repeated and automatic traffic visible in logs.
`--verbose` adds full messages. `--pcap` wraps SIP and RTP datagrams in
synthetic Ethernet, IPv4 and UDP headers. Check the writer's `Close` error
because it includes failures from earlier writes.

For FAIL or ERROR, `Env.Hangup` runs the UAs concurrently with one shared
one-second deadline independent of run cancellation. Queued messages count
as calls up, so an INVITE the script never took still gets its 487. Drain
them first. Answer outstanding BYE or CANCEL with 200. Cancel a pending
outgoing INVITE only after a provisional response. With no response, move
on without waiting. Reject a pending incoming INVITE with 487.

ACK outstanding INVITE finals, including a 2xx crossing CANCEL. Handle
each answering fork separately, matching both tags. ACK a successful
re-INVITE before sending BYE. Use one above the highest local CSeq in
that dialog for BYE. Send it to the SUT's latest Contact, including
changes from successful re-INVITEs and UPDATEs in either direction.
An UPDATE accepted by `auto_answer` also refreshes the target.

Leave hangup to the script on PASS. On every exit, remember the file's
Call-IDs, close SIP and RTP sockets and stop their goroutines before the
next file starts.

### Registration and digest

- `a:register` blocks until the result. Reuse a separate registration
  Call-ID and From tag per UA, increment CSeq on every send and use a
  fresh branch. Match responses to the transaction sent after header
  edits. Skip responses to a lower REGISTER CSeq on the same Call-ID
  without extending the wait. Expiry defaults to 3600 seconds. Zero
  unregisters. File cleanup leaves registrations alone.
  See [examples/register.lua](examples/register.lua)
  for playing both endpoints explicitly in one script.
- Answer a 401 with Authorization and a 407 with Proxy-Authorization.
  `sip.Authorize` selects the first supported Digest challenge in wire
  order. Its credentials replace earlier Digest credentials in that header
  for the same realm and leave those for other realms (RFC 3261 section
  22.3). Support MD5 (also the default), SHA-256 and SHA-512-256. Use
  `qop=auth` when offered. With no qop, omit it for MD5 and use `auth` for
  SHA. Skip unsupported challenges, including `-sess` and `auth-int` alone.
- Registration retries once after a challenge and returns the 200 on success.
  A challenge without a configured password or supported algorithm raises
  ERROR. Refused credentials, unexpected replies and timeouts are FAIL.
- Keep Digest parsing and credential handling in
  [digest.go](internal/sip/digest.go). `a:challenge` answers a REGISTER
  with 401 and other requests with 407 unless `code` says otherwise. It
  offers a fresh nonce and `qop="auth"`, with the host of the Request-URI
  as the default realm and MD5 as the default algorithm. It refuses ACK
  and CANCEL, and a realm with a quote, a backslash or a line break.
- When playing the registrar, pass the response returned by `a:challenge`
  to `check_auth`. `sip.Verify` picks the challenge with the nonce, realm
  and algorithm of the credentials, else the first with their nonce, so
  the error names what differs. With qop it requires an `nc` of 8
  lower-case hex digits. It computes the response on the `uri` of the
  credentials, which may differ from the Request-URI. Errors never quote
  the credentials whole, because the log shows them without `--verbose`.
  A mismatch records a failure and allows the scenario to continue.

## SDP and RTP

- Preserve SDP line order and unknown lines. `s:set` changes every matching
  line across the session and its media. Scope media edits to `s.media[i]`.
  Setting a direction replaces previous directions in that section.
- Use the same audio selection for `sdp.answer` and `rtp:start`. Select
  the first audio stream with a nonzero port and G.711. With `local_sdp`,
  pair media sections by position in `SDP.AudioWith` and require both
  sides to accept the stream and codec. Prefer PCMA (8) over PCMU (0).
  Use media-level connection and direction before session
  defaults. Mirror sendonly and recvonly, retain offered telephone-event
  and decline other streams with port zero.
- An explicit `codec` of 8 or 0 must be present in the selected stream.
  Missing compatible audio or a missing selected codec is FAIL. An invalid
  codec option is ERROR.
- Bind one unconnected RTP socket per UA at creation, using a free even port
  by default. Keep the reader and ticker for the session lifetime. Protect
  sending state and statistics with the session mutex. Count early media
  before `start` and keep receiving after `stop`. A repeated `start` updates
  the destination, payload types and mode.
- Send silence or a 1 kHz tone in 20 ms frames of 160 samples. Echo only
  the selected audio payload type under the local SSRC, sequence number
  and timestamp. Count loss per SSRC so a source change adds no false loss.
- `rtp:dtmf` requires silence or tone and a negotiated telephone-event
  payload type. It blocks until the last packet or cancellation. RFC 4733
  events replace audio on the same sequence, with a fixed timestamp per
  digit, increasing duration and three end packets. Keep the audio clock
  advancing. Duration and pause default to 100 ms. Duration is 20–8000 ms
  and the end repeats occupy the first 40 ms of the pause.
- `rtp:stats()` reports `sent`, `received`, `lost`, `src`, `payload_types`
  and `digits`. Count every received payload type, returning zero for unseen
  types. Decode only the configured telephone-event type. Deduplicate digits
  by event timestamp per SSRC and preserve timestamp order for late packets.

## Generating scenarios

`siptwin gen --sut 192.0.2.2 -o call.lua call.pcap` writes a scenario that
plays the endpoints around the SUT. Use one capture point so frame order
and timing agree. Omitting `-o` writes Lua to stdout.

1. **Read and filter.** `capture.ReadUDP` reads pcap or pcapng, including
   Ethernet, VLAN, Linux SLL/SLL2 and NULL, and reassembles IPv4 fragments.
   Keep frame numbers and timestamps. `Extract` drops non-SIP traffic and
   duplicates, then keeps only Call-IDs with an INVITE.
2. **Assign roles.** `--sut` identifies captured SUT addresses. An IP alone
   matches all ports. In `roles.go` keep messages crossing the SUT boundary
   and list skipped frames in the header. Name endpoints `alice` and `bob`
   by first appearance. Reject a third endpoint or no crossing messages.
   Preserve each leg's remote address.
3. **Choose replay addresses.** `gen -v` changes generated defaults and
   `run -v` overrides them at execution. Use `a` and `b` for binds. Resolve
   remotes from `sa` or `sb`, then `sut`, then the generated default.
4. **Build steps.** In `match.go` and `generate.go`, match responses to the
   opposite direction by transaction. Emit `expect` for incoming traffic,
   qualifying responses by CSeq method. Use `reply` with the live request
   and emit differences from `sip.NewReply`, including removed headers.
   Use `ack` and `cancel` only when their builders reproduce the captured
   Request-URI and generated headers. Fall back to an explicit template
   for unusual messages.
5. **Resolve values.** In `dataflow.go` use only earlier messages of this UA.
   Prefer its own Call-ID, tag, branch and values it originated, even if
   echoed back. Reuse an earlier branch where required. Then search received
   messages newest first for Contact, route set, From/To, RAck and matching
   headers. Keep settings such as Allow and Max-Forwards literal.
6. **Rewrite addresses.** Replace complete address tokens before bare IPs.
   When both ends share an IP, Via, Contact and SDP use the local IP, while
   Request-URI, To and Route use the remote IP. Map outgoing SDP connection
   lines to `local_ip` and nonzero audio ports to `rtp_port`. Preserve zero
   ports and remaining literals.
7. **Handle credentials.** For each Digest credential, find the newest
   received 401 or 407 whose `sip.AuthorizedRealm` matches. If several
   credentials share a header name and realm, keep them all as captured.
   For each unique match, omit the line from `render` and emit `authorize`
   with the captured username and `vars.password` before `send`. Keep
   unmatched credentials, ACK and CANCEL credentials and challenges sent
   by the UA literal, including any addresses in their values.
8. **Reproduce timing and media.** Insert `sleep` before outgoing steps for
   gaps over 50 ms. Set an incoming timeout to twice the gap only when that
   exceeds 5000 ms. In `media.go` start or retarget silence toward live SUT
   SDP after offer/answer, including early media and late offers. Stop on
   disabled audio, BYE or a cancelled or failed initial INVITE. A cancelled
   or failed re-INVITE leaves existing media running. Ignore SDP in
   responses of 300 and above (RFC 3261 section 14.1).
9. **Write readable Lua.** Keep deterministic frame order, integer
   milliseconds, the capture basename and per-step frame and time comments.
   Assign globals only to referenced messages, using names such as
   `alice_200_invite`. Escape captured `{{` and choose Lua long brackets
   that cannot close inside the text. End with `expect_none(500)` for each
   UA. Leave content assertions to the scenario author.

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

Multipart SDP, codecs beyond PCMA and PCMU, and replay of captured RTP
payloads are unsupported. `gen` sends silence in place of captured audio
and telephone events. Digest has no `-sess` algorithms, auth-int or AKA.
Generation still uses templates for BYE, PRACK and re-INVITE. It follows
values within each UA and leaves values copied across legs literal.

Possible extensions include TCP, TLS, WebSocket, IPv6, more dialog helpers
and cross-leg data flow. Load testing, a terminal UI and SIPp XML migration
are outside the current functional testing scope.
