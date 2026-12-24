# Repository test decisions

## Toolchain

- Run every command that needs the toolchain through the flake, never an activated shell:
  `nix develop "path:$PWD" -c lake build`, `nix develop "path:$PWD" -c lake exe <name>`, and
  `nix develop "path:$PWD" -c bash <scenario command>`. The shell provides the official Lean release that
  `lean-toolchain` names (4.35.0), `cc`, and OpenSSL's headers and libraries. OpenSSL 3.5.0 or
  later is required; `c/openssl.c` refuses to compile against an older OpenSSL. Where the flake
  cannot be built, run the same commands with the toolchain `lean-toolchain` names and say which
  of the two ran.
- `nix develop "path:$PWD" -c lake build` builds the `Tls` library, which is the default target. The library
  target is the root module `Tls` plus the modules it imports (`Tls.Config`, `Tls.Session`, `Tls.Handshake`,
  `Tls.Server`) and the explicitly listed `Tls.Policy`; `Tls/Test/Main.lean`, `Tls/Test/ServerMain.lean`, and
  everything under `tests/` are outside that target. An executable is built on demand, by name (for example
  `nix develop "path:$PWD" -c lake build tls-contract`, `nix develop "path:$PWD" -c lake exe tls-contract`,
  or `nix develop "path:$PWD" -c lake build tls-server-contract`), and its module is compiled only then.
- `lake build` is compilation evidence: the package loads and its Lean modules elaborate. It is
  not evidence that a session, a handshake, or a peer exchange behaves as claimed, and it
  exercises no OpenSSL call. The scenario shell scripts below require the `tls-contract` executable
  at `.lake/build/bin/tls-contract`; build it first with
  `nix develop "path:$PWD" -c lake build tls-contract` (or let `lake exe tls-contract` build and run it).
  The server runner requires `tls-server-contract` at `.lake/build/bin/tls-server-contract`; build it
  first with `nix develop "path:$PWD" -c lake build tls-server-contract`.
- The commands that produce the evidence are:
  - `nix develop "path:$PWD" -c lake exe tls-contract` — S1. A bare invocation runs `tests/suite/run.sh` and
    exits with its status.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh` — S1, the full suite from the shell. It runs C5, S6,
    S7, S9, S10, S11, S12, S13, S14, S15, and S16 directly and then the unchanged bridge driver and the
    handshake runner as their own groups. S16-fallback runs on Linux and Darwin; on any other host the full
    suite prints that it is not run.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S9-session` — S9 only: sets up the loopback
    echo peer and runs the single public-session case. An unknown filtered case name exits 2.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S10-close` — S10-close only: sets up the
    loopback echo peer, abandons a request prefix at rest, and checks the queued shutdown and the peer close.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S11-incomplete-pair` — a one-sided client identity configuration is refused as `setup`, with absent and complete-pair controls.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S11-cert-load` — an invalid client certificate is refused as `.clientCertificate`.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S11-key-load` — an invalid client private key is refused as `.clientKey`.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S11-identity-status` — `hasIdentity` is false without the pair and true with it.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S11-key-check` — a mismatched key is refused as `.clientKeyCheck` before peer bytes; receive-timeout, genuine-EOF, and EINTR controls run with it. The EINTR injection shim is an ELF preload injected through `LD_PRELOAD`, which Darwin's loader ignores, so the control cannot run there and the case reports the missing injection marker as a failure.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S11-mtls` — a strict TLS 1.3 peer observes the configured subject; missing identity becomes `.clientIdentityRequired` on the first terminal read after WANT servicing; TLS 1.2 reports `.handshake`.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S12-abandon` — S12-abandon only: sets up the
    loopback reporting echo peer, writes a short payload and abandons it with the queued ciphertext neither
    taken nor sent, checks the abandoned output/write/shutdown surface, and requires the peer's one structured
    ending line to be `peer: stream=truncated received_shutdown=0`.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S13-alert` — a no-identity session's client-side
    handshake reports `.complete` once its Finished is sent, and the strict TLS 1.3 peer then refuses the
    no-identity client with a `certificate_required` alert. The case feeds the peer's alert without a read
    first, queries `failure?`, and requires `.clientIdentityRequired` from it; the following read replays that
    same typed refusal rather than an end.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S13-buffered` — after the peer's complete early
    response and a failed caller transport write of the queued request, `failure?` reports no failure while that
    plaintext is still buffered, and the reads return exactly the peer's response in order before the read
    reports the truncated end of a peer that sent no `close_notify`.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S13-idle` — an established but idle session
    reports no failure from `failure?`, and the following read keeps its existing `wantRead` outcome.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S13-abort` — a peer that ends without an alert or
    `close_notify` reports no failure from `failure?`, while the read still reports `.truncated`.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S13-other-alert` — after a TLS 1.2 handshake, a
    raw post-handshake ChangeCipherSpec written to the echo peer is refused by it with a fatal alert; feeding
    the peer's alert without a read first reports `.record` from `failure?`, and the following read replays that
    same refusal.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S13-record` — a malformed record fed without a
    peer reports no failure from `failure?`, while the read still reports `.record`.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S13-released` — `failure?` on a freed session
    raises an `IO.Error` naming `Tls.Session.failure?` and the release, instead of reaching the released handle.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S13-abandoned` — `failure?` on an abandoned
    session reports no failure.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S14-after-data` — after the handshake, the
    enabled client sends its request; the peer compares the received bytes with the configured request before
    it asks for an identity, then reports the request and the subject of the certificate it verified, which the
    case binds to the configured payload and certificate path.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S14-before-data` — the peer requests the
    post-handshake identity immediately after the handshake, before any application byte; the client services
    it through the public read, the peer verifies the configured subject, and the client then reads back
    exactly the request it sent.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S14-no-identity` — an enabled client without an
    identity reports the peer's post-handshake refusal as `.clientIdentityRequired` from its first terminal
    read, not as a handshake refusal.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S14-opt-out` — the default ClientHello omits
    the post-handshake extension and the peer's request API reports exactly
    `SSL_R_EXTENSION_NOT_RECEIVED`; a same-invocation enabled control advertises the extension, completes the
    request, and has the configured subject verified.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S15-env-file` — with `SSL_CERT_FILE` naming the
    suite CA, a session with no `caFile` verifies the loopback peer.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S15-env-dir` — with `SSL_CERT_DIR` listing an
    absent directory and then a hashed directory holding the suite CA, a session with no `caFile` verifies
    the loopback peer.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S15-no-store` — with `SSL_CERT_FILE` and
    `SSL_CERT_DIR` naming absent paths, a session with no `caFile` is refused as `setup` before any handshake
    byte, and the same-run `--ca` control verifies the loopback peer.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S15-unusable-store` — the same refusal and
    control when both variables name an existing file that holds no certificate and is no directory.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh --case S16-fallback` — with `SSL_CERT_FILE` and
    `SSL_CERT_DIR` unset, an inline preload shim hides the binary's compiled-in default file and redirects
    `/etc/ssl/certs/ca-certificates.crt` to the suite CA; a session with no `caFile` completes the handshake
    against the echo peer and reads back exactly the payload it wrote. The shim must record its load and the
    suppression, and the redirect whenever the case passes. The case runs on Linux and Darwin: Linux injects
    the shim with `LD_PRELOAD`, while Darwin injects it with `DYLD_INSERT_LIBRARIES` and interposes `fopen`
    through `__DATA,__interpose`, binding the plain `_fopen` symbol OpenSSL imports and calling the displaced
    implementation directly.
  - `nix develop "path:$PWD" -c bash tests/handshake/run.sh` — H1–H8, H10–H16, and H18–H31: the record-free
    TLS 1.3 handshake conformance cases. The runner generates fresh credentials, compiles the independent
    OpenSSL QUIC-TLS peer fixture `fixtures/handshake/peer.c`, and runs one invocation per case over loopback.
  - `nix develop "path:$PWD" -c bash tests/handshake/run.sh --case H16` — one named handshake case with its
    peers. `--case` accepts only a shipped H ID; an unknown name exits 2.
  - `nix develop "path:$PWD" -c bash tests/handshake/run.sh --case H16 --valgrind` — H16 under memcheck: its
    abort, idempotent-release, and post-release paths must report zero definite and indirect leaks.
  - `nix develop "path:$PWD" -c bash tests/handshake/run.sh --case H29 --valgrind` — H29 under memcheck: its
    server abort, idempotent-release, and post-release paths must report zero definite and indirect leaks.
  - `nix develop "path:$PWD" -c bash tests/handshake/run.sh --valgrind` — every handshake case under memcheck.
  - `nix develop "path:$PWD" -c bash tests/bridge/run.sh` — C1–C8, the bridge contracts and their same-run
    positive controls.
  - `nix develop "path:$PWD" -c bash tests/bridge/run.sh --valgrind` — the bridge run under memcheck plus the
    64-exchange leak loop.
  - `nix develop "path:$PWD" -c lake env lean tests/policy/Check.lean` — P1, the policy transition control.
  - `nix develop "path:$PWD" -c lake build tls-server-contract` — builds the on-demand server conformance
    executable at `.lake/build/bin/tls-server-contract`; its module `Tls.Test.ServerMain` and the OpenSSL
    bridge compile only then.
  - `nix develop "path:$PWD" -c bash tests/server/run.sh` — V1–V14, the server-mode record session
    conformance cases. Build `tls-server-contract` first; an absent executable is a harness error (exit 2).
    The runner generates fresh credentials under a temporary directory, compiles the independent OpenSSL 3.5
    client peer `fixtures/server/peer.c`, and runs one driver invocation per peer case over `127.0.0.1`
    loopback; the driver carrier `Tls/Test/ServerMain.lean` owns the socket while the library imports no socket
    or concurrency runtime. `V14-concurrent` starts five independent peer processes (a sequential seed-0
    control and four seeded workers), passes `--evidence-file` to the driver, and checks the observed
    OS-thread identities, barrier participants, payload seeds, and timestamps in that evidence file; the
    driver's single result line, empty stderr, and readiness-file protocol are unchanged. `V13-import` is the
    exception: it runs no loopback peer and starts no readiness file; the driver inspects the six library
    modules with `Tls/Test/ServerMain.lean` as the affirmative control, checks `Tls/Handshake.lean` imports
    only `Tls.Config`, and the runner compiles `tests/server/ImportCheck.lean`.
  - `nix develop "path:$PWD" -c bash tests/server/run.sh --case V4-records` — one named server case with
    its peer. `--case` accepts only a shipped V ID; an unknown name exits 2.
  - `nix develop "path:$PWD" -c bash tests/server/run.sh --valgrind` — every server case under memcheck,
    requiring zero definite and indirect leaks over create, refusal, use, and free paths.
  - `nix develop "path:$PWD" -c bash tests/server/run.sh --case V12-reuse --valgrind` — V12-reuse under
    memcheck: context reuse, interleaved sessions, a live session after `Context.free`, and idempotent frees
    report zero definite and indirect leaks.
  - `nix develop "path:$PWD" -c bash tests/server/run.sh --case V14-concurrent` — V14-concurrent alone: a
    sequential seed-0 control on one shared context followed by four dedicated OS-thread workers
    concurrently calling `Session.new`, each completing a handshake, 4096-byte seeded payload echo, and
    clean close against its own independent peer, with the driver's thread-evidence file checked by the
    runner.
  - `nix develop "path:$PWD" -c bash tests/server/run.sh --case V14-concurrent --valgrind` — V14-concurrent
    under memcheck: the concurrent shared-context sessions, their independent peer exchanges, and the
    context and session frees report zero definite and indirect leaks.
  - `nix develop "path:$PWD" -c bash tests/server/run.sh --case V1-setup-path --valgrind` — V1-setup-path
    under memcheck: every setup refusal and complete-pair and no-client-auth control report zero definite
    and indirect leaks.
  - `nix develop "path:$PWD" -c lake env lean tests/server/ImportCheck.lean` — V13-import focused import
    check: compiles a module that imports only `Tls.Handshake` and uses its public types, proving
    `Tls.Handshake` is usable without `Tls.Server`. The runner's V13-import case also searches the library
    modules for `Std.Async` and `LeanIn` with an affirmative control on `Tls/Test/ServerMain.lean`.
  - `nix develop "path:$PWD" -c bash -c 'lake build tls-contract && { test ! -f tests/server/run.sh || { lake build tls-server-contract && bash tests/server/run.sh; }; } && bash tests/suite/run.sh && bash tests/bridge/run.sh && bash tests/handshake/run.sh && lake env lean tests/policy/Check.lean'` — the full gate with the server suite included, building the client and server conformance executables on demand before running every suite and the policy check.

## Scenario IDs

- `S1` — the full suite: one verdict per case and a nonzero aggregate on any mismatch.
- `S2` — C2 `untrustedCa` and C2-trusted, changing only the client's trust configuration.
- `S3` — C3 `hostnameMismatch` and C3-name-match, changing only the verified host name.
- `S4` — C6-h2 uses client offer `h2,http/1.1` with peer selection `h2`; C6-none uses client offer `h2`
  with peer offer `http/1.1`, so no protocol is selected.
- `S5` — C7-close and C7-truncated, changing only whether the peer sends `close_notify`.
- `S6` — `S6-stall`: the public `Tls.Session` reports `wantRead` for a silent echo peer.
- `S7` — `S7-write-order`: the public write accepts a short prefix, resumes at `offset + count`,
  and the peer's echo matches the exact 40,000-byte payload in order.
- `S8` — `C5`: a readable CA file is accepted, an absent path is refused as `setup` (explicit
  `--ca-absent` or the derived `<ca>.absent`), and a mode-000 file is refused as `caFile`.
- `S9` — `S9-session`: the public session completes a handshake, reports the negotiated ALPN
  protocol, reads `wantRead`, accepts a positive short write of the 40,000-byte payload and resumes
  at `offset + count`, reads the exact ordered echo and a clean `eof`, releases with `free`, and
  refuses a call after release.
- `S10` — `S10-close`: a 1,000-byte request prefix is written and abandoned at rest; `shutdown`
  reports `queued`, the peer echoes exactly that prefix, and its answering `close_notify` ends the
  stream cleanly. `S10-refused`: a session whose handshake never started reports `refused` and
  queues no output.

- `S11-incomplete-pair` — supplying exactly one of `clientCertFile` and `clientKeyFile` returns `setup`; absent and complete pairs are controls.
- `S11-cert-load` — certificate loading failure returns `.clientCertificate`.
- `S11-key-load` — private-key loading failure returns `.clientKey`.
- `S11-identity-status` — `hasIdentity` reports false without a pair and true with a pair.
- `S11-key-check` — a mismatched pair returns `.clientKeyCheck` before any peer handshake byte; the receive-timeout control requires peer status 4, while genuine EOF and EINTR remain distinct.
- `S11-mtls` — a strict TLS 1.3 peer observes the configured certificate subject; without identity, `.clientIdentityRequired` is returned on the first terminal read after any WANT results. A TLS 1.2 missing-identity handshake reports `.handshake`.
- `S12-abandon` — a session that accepted a short payload is abandoned with its queued ciphertext never
  taken or sent: `takeOutput` reports no output, a later `write` fails with an `IO.Error` naming
  `Tls.Session.write` and the abandonment, `shutdown` reports `refused` and queues no alert, and the
  reporting strict peer ends with the one structured line `peer: stream=truncated received_shutdown=0`.
- `S13-alert` — a no-identity session's client-side handshake reports `.complete` once its Finished is sent,
  and the strict TLS 1.3 peer then refuses the no-identity client with a `certificate_required` alert. The
  alert bytes are fed without a read first, `failure?` reports `.clientIdentityRequired`, and the following
  read error is that same value rather than `eof`.
- `S13-buffered` — the peer sends one complete response and ends the transport, and the caller's transport
  write of the queued request fails. `failure?` reports none while that plaintext is still buffered, the
  reads return exactly the response the peer sent, in order, and then report `.truncated`.
- `S13-idle` — after a completed handshake with a silent peer, `failure?` reports none and the read keeps its
  `wantRead` outcome.
- `S13-abort` — a peer ends the transport without an alert or `close_notify`; after the received bytes are fed
  and the end reported, `failure?` reports none while the read reports `.truncated`.
- `S13-other-alert` — after a TLS 1.2 handshake, a raw post-handshake ChangeCipherSpec written to the echo peer
  is refused by it with a fatal alert; the peer's alert bytes are fed without a read first, `failure?` reports
  `.record`, and the following read replays that same refusal.
- `S13-record` — a malformed TLS record is fed through the public `feed` with no peer; `failure?` reports none
  while the read reports `.record`.
- `S13-released` — after `free`, `failure?` raises an `IO.Error` naming `Tls.Session.failure?` and the release.
- `S13-abandoned` — after `abandon`, `failure?` reports none.
- `S14-after-data` — after a completed TLS 1.3 handshake the enabled client sends its request, and the peer
  compares the received bytes with the configured request before it requests the post-handshake identity. It
  then reports the received request and the subject of the certificate it verified; the case requires both to
  match the configured payload and the subject of the exact configured certificate path.
- `S14-before-data` — the peer requests the post-handshake identity immediately after the handshake, before
  any application byte. The client services it through the public read, the peer reports the subject of the
  certificate it verified, and the client then sends the request and reads back exactly that echo, proving
  subsequent request data is handled.
- `S14-no-identity` — an enabled client without an identity has the peer's post-handshake request refused as
  the TLS 1.3 `certificate_required` alert, which its first terminal public read reports as
  `.clientIdentityRequired`.
- `S14-opt-out` — the default `postHandshakeAuth` ClientHello omits the post-handshake extension and the
  peer's supported request API reports exactly `SSL_R_EXTENSION_NOT_RECEIVED`. The same invocation's enabled
  control has the extension present, completes the request, and has the configured subject verified.
- `S15-env-file` — control: `SSL_CERT_FILE` names the suite CA; a session with no `caFile` completes against the
  echo peer, so the environment still selects the platform store and no fallback bundle replaces it. It passes
  on the pre-fallback behavior too and does not establish the advertised fallback.
- `S15-env-dir` — control: `SSL_CERT_DIR` is `<absent>:<hashed dir>`, the hashed directory holding only the
  suite CA under its subject-hash name; a session with no `caFile` completes against the echo peer. It passes
  on the pre-fallback behavior too and does not establish the advertised fallback.
- `S15-no-store` — `SSL_CERT_FILE` and `SSL_CERT_DIR` name paths the driver proved absent. A session with no
  `caFile` is refused as `setup` when it is created; on the bridge before the platform-store probe the
  session was created and every peer was then refused as `untrustedCa`. The same-run control adds `--ca` and
  completes against the same peer.
- `S15-unusable-store` — `SSL_CERT_FILE` and `SSL_CERT_DIR` both name one existing file that holds no
  certificate. Existence alone is not a store, so the outcome and the control are those of `S15-no-store`.
- `S16-fallback` — with `SSL_CERT_FILE` and `SSL_CERT_DIR` unset and the binary's compiled-in default file
  suppressed, the driver redirects `/etc/ssl/certs/ca-certificates.crt`, the first platform candidate and the
  NixOS system bundle path, to the suite CA. A session with no `caFile` completes the handshake against the
  echo peer and reads back exactly the payload it wrote, so the only anchor that can verify that peer is the
  redirected bundle. The shim records its load, the suppression, and the redirect, so a pass without the
  fallback is a harness problem. The case runs on Linux and Darwin. Linux injects the shim as an ELF preload
  with `LD_PRELOAD`; Darwin injects it with `DYLD_INSERT_LIBRARIES` and interposes `fopen` through the
  `__DATA,__interpose` section, binding the plain `_fopen` symbol OpenSSL imports and calling the displaced
  implementation directly. A host that is neither Linux nor Darwin does not run the case.
- Not covered by the suite: one variable set while the other location keeps its compiled-in default, the
  elevated-privilege rule, and a failure to allocate while the directory list is probed; the first two depend on
  the linked OpenSSL's compiled-in paths and on privileges no case changes, and the third needs an allocation
  failure the suite does not force.
- `FC1` — not shipped: C5 preflight and trust-anchor path classification.
- `FC2` — not shipped: Valgrind missing, malformed, duplicate, and valid count controls.
- `FC3` — not shipped: successful-child stderr suppression.
- `FC4` — not shipped: cleanup failure and retained-path reporting.
- `P1` — the policy transition control: every event sequence up to length four, terminal
  absorption, and the close-start and transport-end detector controls. The kernel-checked
  invariants admit only the axioms listed under Behavior.
- `H1` — client handshake completes against an independent OpenSSL QUIC-TLS peer with verified
  certificate and negotiated ALPN; exactly one `Event.complete` carries `alpn = "h2"`, the negotiated
  cipher suite, and `some` peer extension-0x39 payload, and no completion appears before authentication.
- `H2` — client outbound `Event.output` chunks are phase-tagged TLS handshake message bytes with no TLS
  record framing, nondecreasing TLS phases, exact declared-length consumption, and agreement with the
  peer's parsed message stream.
- `H3` — client whole-message and byte-split feeds produce equal completion fields and matching secret
  structure; each run's secrets match its own peer keylog, outbound per-phase bytes match the peer's
  received bytes, and `feed(.early, ...)` or a wrong-phase feed is refused `.handshake none` without
  ending the session.
- `H4` — client per-direction handshake and application secrets carry the negotiated suite and match the
  independent peer keylog byte-for-byte for SHA-256 and SHA-384 suites, with no unnegotiated-suite secret.
- `H5` — the default client cipher-suite offer is exactly
  `[TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256]` in order, and `Complete.suite` plus every
  `Secret.suite` equal the fixture's negotiated suite.
- `H6` — explicit client `cipherSuites` controls the wire offer and negotiated suite; a peer with no
  mutually offered suite yields no completion and no client output beyond the initial ClientHello;
  empty `cipherSuites` is refused `.setup` before any peer byte.
- `H7` — nonempty client `extensionPayload` reaches the peer byte-identically in ClientHello extension
  0x39, and the peer payload appears only on the authenticated `Event.complete` with the exact sent bytes.
- `H8` — default empty client `extensionPayload` is sent as a present zero-length extension 0x39, and a
  peer present-but-empty extension yields `complete.extensionPayload = some #[]`, distinct from absent.
- `H10` — a client with empty `tls.alpn` is refused `.refused .setup none` before any output; the
  control offering `h2` drains a ClientHello whose ALPN extension offers `h2`.
- `H11` — a peer that selects no ALPN protocol yields `.refused .handshake` with no completion and a
  terminal session; the control selecting `h2` completes.
- `H12` — client verification refusals are typed (`.untrustedCa`, `.hostnameMismatch`, and `.protocolVersion`
  for a TLS 1.2 peer), expose the last outbound alert code matching an independent reference client, queue
  no completion, and exclude alert bytes from drained output.
- `H13` — client identity pair setup/load refusals are typed (`.setup`, `.clientCertificate`, `.clientKey`,
  `.clientKeyCheck`) before any peer byte; a configured pair completes and the strict peer verifies the
  configured subject.
- `H14` — client NewSessionTicket and resumption are suppressed: the ClientHello carries no session_ticket
  (35) or pre_shared_key (41) extension, with same-run parser presence controls, and an injected
  application-phase ticket produces no event or second completion while a KeyUpdate control yields
  `Error.keyUpdate`.
- `H15` — application-phase KeyUpdate fed to a client session yields the distinct terminal `.keyUpdate`
  at every split, including header/body splits and concatenated messages; a non-KeyUpdate control with
  byte 24 in its body is never `.keyUpdate`.
- `H16` — client `abort` clears pending output (`drain` returns `#[]`), later `feed`/`drive` throw
  operation-naming `IO.Error`, `free` is idempotent, `drain` after `free` fails, and valgrind reports no
  definite or indirect leaks (`--case H16 --valgrind`).
- `H18` — a client offering only `h2` refuses a peer selecting unoffered `http/1.1` as
  `.refused .handshake` with no alert bytes in drained output; the control offering `http/1.1` completes.
- `H19` — server handshake completes against an independent client with verified client certificate,
  server ALPN preference (`h2` chosen from client offer `http/1.1,h2`), negotiated suite, and byte-exact
  peer extension payload.
- `H20` — server outbound `Event.output` chunks are phase-tagged handshake message bytes with no TLS
  record framing and match the fixture client's parsed message stream.
- `H21` — server whole-message and byte-split feeds produce equal completion fields; each run's secrets
  match its own client keylog, per-phase outbound bytes match the client's received bytes, and
  `feed(.early, ...)` or a wrong-phase feed is refused `.handshake none` without ending the session.
- `H22` — server per-direction handshake and application secrets carry the negotiated suite and match the
  independent client keylog byte-for-byte for SHA-256 and SHA-384 suites.
- `H23` — server extension-0x39 payload exchange: empty local payload sends length zero and nonempty sends
  exact bytes; client nonempty and present-empty payloads appear only on `Event.complete` as `some` exact
  bytes and `some #[]`.
- `H24` — server no-common-ALPN (client offers only `http/1.1`) is `.refused .handshake (some 120)` and
  client offering no ALPN is `.refused .handshake none`, both terminal with no completion; empty server
  `tls.alpn` is `.setup` before peer bytes; the control completes with `h2`.
- `H25` — server client-certificate verification is fail-closed: missing client certificate is
  `.peerCertificateRequired alert`, untrusted chain is `.refused .untrustedCa alert`, alert codes match an
  independent reference server, no completion is emitted, alert bytes stay out of output, and the trusted
  client control completes.
- `H26` — server identity pair validation returns `.setup`, `.serverCertificate`, `.serverKey`, or
  `.serverKeyCheck` before any handshake byte with zero peer bytes; client role refuses server credential
  fields; server `tls.host` and `tls.postHandshakeAuth` are ignored with no post-completion CertificateRequest.
- `H27` — server NewSessionTicket and resumption are suppressed: no type-4 message appears in server
  output or events, same-run type-4 parser controls see the constructed ticket, expected server flight
  messages are present, and no ticket event or second completion appears.
- `H28` — application-phase KeyUpdate fed to a server session yields terminal `.keyUpdate` at every split,
  with a non-KeyUpdate control proving no misclassification.
- `H29` — server `abort` clears pending output, later protocol calls throw operation-naming `IO.Error`,
  `free` is idempotent, `drain` after `free` fails, and valgrind reports no definite or indirect leaks
  (`--case H29 --valgrind`).
- `H30` — a client against a constructed cryptographically valid server flight omitting extension 0x39
  completes with `complete.extensionPayload = none`; same-run present nonempty and present-empty controls
  yield `some` exact bytes and `some #[]`.
- `H31` — client IP-literal `tls.host = "127.0.0.1"` verifies an IP-SAN certificate and sends no SNI;
  `127.0.0.2` is `.refused .hostnameMismatch alert` matching an independent reference client, with no
  completion and a positive control.
- `H9` and `H17` are not shipped scenario IDs; the client peer-absent extension-0x39 branch is covered by
  `H30`.

### Server conformance (V1–V14)

`tests/server/server.contract.md` records the actor, boundary, given/when/then, and relational bindings for
each case. Every case except `V13-import` runs over `127.0.0.1` against the independent OpenSSL client
`fixtures/server/peer.c`; `V14-concurrent` starts one sequential control peer and four independent worker
peers over loopback and uses four dedicated OS threads in the driver, with the runner checking the driver's
thread-evidence file; `V13-import` inspects the library sources and compiles
`tests/server/ImportCheck.lean`. The driver `Tls/Test/ServerMain.lean` owns the loopback socket while the
library modules own no socket and import no concurrency runtime.

- `V1-setup-path` — `Context.new` refuses an empty or NUL-carrying server certificate path, key path, or
  `caFile`; a supplied `caFile` with `requireClientCert = false`; an empty, comma-carrying, NUL-carrying, or
  over-255-byte ALPN entry; and an empty ALPN list under `.require`, each as `.error (.refused .setup none)`.
  A byte-counting peer connection observes zero bytes on every refusal; the complete-pair no-client-auth
  control and the loadable-CA client-auth control complete with ALPN `h2` and a clean close.
- `V1-cert-load` — an absent, unreadable, or malformed server certificate file is refused
  `.error .serverCertificate` with a zero-byte peer report; the complete-pair control completes with ALPN
  `h2` and a clean close.
- `V1-key-load` — an absent, unreadable, or malformed server private-key file is refused
  `.error .serverKey` with a zero-byte peer report; the complete-pair control completes with ALPN `h2` and
  a clean close.
- `V1-key-check` — a valid server certificate paired with a different valid private key is refused
  `.error .serverKeyCheck` with a zero-byte peer report; the matching-pair control completes with ALPN `h2`
  and a clean close.
- `V1-trust` — with `requireClientCert = true`, an absent `caFile` path is refused
  `.error (.refused .setup none)`, a present unloadable `caFile` as `.error (.refused .caFile none)`, and no
  `caFile` with no usable platform store as `.error (.refused .setup none)`, each on a zero-byte connection;
  the loadable-CA client-auth control completes with `selectedAlpn = some "h2"` and `peerSubject?` equal to
  the configured trusted client certificate's RFC 2253 subject, and the `requireClientCert = false`
  no-client-auth control starts on the no-store host without probing the platform store and closes cleanly.
- `V2-preference` — server preference order selects the first configured protocol offered by the client
  across `h2,http/1.1`, `http/1.1,h2`, and `spdy/3,h2,http/1.1` with opposite client ordering; `selectedAlpn`
  and the peer's negotiated ALPN agree with that first configured entry.
- `V2-no-common` — a client offering only an unlisted protocol under `.require` is refused
  `.error .noCommonAlpn (some 120)`; the peer observes fatal alert 120 and `selectedAlpn` is `none`; the
  common-protocol control completes with `h2`.
- `V2-allow-none` — a `.allowNone` server with ALPN `h2` and a client omitting ALPN completes with
  `selectedAlpn = none` and no peer ALPN; an empty `alpn` list under `.allowNone` also accepts absent ALPN
  with `none` but refuses any offered protocol as `.error .noCommonAlpn (some 120)` with peer alert 120; the
  control completes with `h2`.
- `V2-require-missing` — a client omitting the ALPN extension under `.require` is refused
  `.error .noCommonAlpn (some 120)` before any ServerHello, with drained output exactly `15030300020278`
  and peer alert 120; the control offering `h2` completes.
- `V2-present-empty` — raw ClientHello probes with a present-but-empty ALPN extension (zero-length data or
  `00 00` `ProtocolNameList`) are refused `.error (.refused .handshake (some 50))` under `.allowNone` and
  `.error .noCommonAlpn (some 120)` under `.require`, with the drained alert record `15030300020278` on the
  `.require` rows and the peer observing alert 50 or 120 accordingly; the valid ALPN control completes.
- `V2-malformed` — a raw ClientHello probe with malformed `00 01 00` ALPN list is refused
  `.error (.refused .handshake (some 50))` under both policies with peer alert 50; the control completes with
  `h2`.
- `V3-trusted` — with `requireClientCert = true` and a trusted CA, the handshake completes, `selectedAlpn` is
  `some "h2"`, and `peerSubject?` equals the configured client certificate's RFC 2253 subject
  (`O=Trusted,CN=client`); both accessors are `none` before completion, and the peer verifies the server
  subject `CN=localhost` and closes cleanly.
- `V3-missing` — a client presenting no certificate is refused `.error .peerCertificateRequired (some 116)`
  with peer alert 116 and `peerSubject?` and `selectedAlpn` `none`; the same-config trusted control completes
  with the trusted subject.
- `V3-untrusted` — a client certificate from an untrusted CA is refused
  `.error .peerCertificateUntrusted (some 48)` with peer alert 48 and `peerSubject?` `none`; the trusted
  control completes with the trusted subject.
- `V3-expired` — an expired client certificate is refused `.error .peerCertificateExpired (some 45)` with
  peer alert 45 and `peerSubject?` `none`; the trusted control completes with the trusted subject.
- `V3-not-yet-valid` — a not-yet-valid client certificate is refused
  `.error .peerCertificateExpired (some 42)` with peer alert 42 and `peerSubject?` `none`; the trusted
  control completes with the trusted subject.
- `V3-tampered` — a client certificate with one flipped DER signature byte is refused
  `.error .peerCertificateInvalid (some 51)` with peer alert 51 and `peerSubject?` `none`, after draining
  the whole OpenSSL error queue; the untampered control completes with the trusted subject.
- `V3-malformed` — a client certificate carrying an unsupported critical extension is refused
  `.error .peerCertificateInvalid alert` whose alert code equals the independent peer's observed fatal alert
  for the same refusal (`46` on OpenSSL 3.5.8) and `peerSubject?` is `none`; the trusted control completes
  with the trusted subject.
- `V4-records` — after handshake completion and drain of the final flight, a 40,000-byte deterministic
  payload is read in bound chunks of 100, 1,000, and 16,384 bytes (a short read occurs), written back with
  short write counts resumed at `offset + count` until all 40,000 bytes are accepted, and the peer reports
  exact echo match and a clean close; no output is left undrained.
- `V5-chunked` — handshake and record ciphertext read in 1-, 2-, and 3-byte chunks with `takeOutput` drained
  after every call completes the handshake and exchanges the exact 512-byte payload and a clean close; a
  same-run whole-feed control produces equal completion and received payload.
- `V6-close` — with peer plaintext buffered, `shutdown` reports `queued` and queues a `close_notify`; the
  read after local shutdown returns the buffered `peer-data`, the next read reaches `.ok .eof`, and the peer
  reports `sent_shutdown=1` and `received_shutdown=1`.
- `V6-write-after-shutdown` — after the first `shutdown`, writes at offset zero and at the end offset return
  `.error .writeAfterShutdown`, while `takeOutput` is empty after them and `feed`, `read`, and retried
  `shutdown` continue; the peer reports exactly the pre-shutdown `before` payload and a clean close.
- `V6-truncated` — a peer that ends the transport without `close_notify` yields
  `.error (.refused .truncated alert)` after delivering `peer-data`, never `.ok .eof`, with peer report
  `sent_shutdown=0`, `received_shutdown=0`, and `stream=abrupt`; a same-invocation clean-close control
  connection under the same context and read detector reaches `.ok .eof` with the server's `close_notify`
  queued and peer report `sent_shutdown=1`, `received_shutdown=1`, `stream=closed`, and `alert=0`.
- `V6-shutdown-incomplete` — `shutdown` before any handshake progress reports `refused` and queues no output
  while the connection observes zero server bytes; the completed-handshake control reports `queued` and
  closes cleanly.
- `V6-write-after-peer-close` — after reading the peer's `close_notify` as `.ok .eof`, a write before local
  `shutdown` is accepted with a positive count and delivered as exactly `late-write`; a write after local
  `shutdown` returns `.error .writeAfterShutdown`, and the peer reports `received_shutdown=1`.
- `V7-keyupdate` — incoming not-requested and update-requested KeyUpdates, alone and with application data,
  are handled transparently by `read` (returning data or `wantRead`, never an error and never `failure?`
  output); the answer to an update-requested KeyUpdate appears with the next server write, not on `read` or
  `shutdown` (which queues only the 24-byte `close_notify`); `handshake` does not consume a post-handshake
  KeyUpdate, and `Tls.Server.Error` has no `keyUpdate` constructor.
- `V8-tickets` — one context across two independent connections with a client session cache and message
  callback yields ALPN `h2`, clean closes, affirmative ServerHello/Finished observations, zero
  NewSessionTicket messages and zero new-session callbacks on both connections, and `resumed=0` on the
  second connection; after each completed handshake the independent peer attempts renegotiation
  (`SSL_renegotiate` and a second handshake) and observes `renegotiate_result=0`, `renegotiate_pending=0`,
  second-handshake success, and zero sent ClientHello or handshake messages while the server still reports
  `complete` with empty output and no renegotiation exchange bytes.
- `V9-tls12` — a TLS 1.2-only client is refused `.error (.refused .protocolVersion (some 70))` with peer
  alert 70 and `selectedAlpn = none`; the TLS 1.3 control completes with `h2`.
- `V9-malformed-hello` — raw ClientHello probes with a short one-byte body, an empty body, and a real
  ClientHello missing `signature_algorithms` are each refused `.error (.refused cause alert)` with cause
  `handshake` or `record` and an alert code equal to the peer-observed alert (measured 50, 50, and 109 on
  OpenSSL 3.5.8); `selectedAlpn` and `peerSubject?` are `none`, and the valid TLS 1.3 control completes with
  `h2`.
- `V10-accessors` — `selectedAlpn` and `peerSubject?` are `none` before completion; after an allowed
  non-mTLS completion `selectedAlpn` is `some "h2"` and `peerSubject?` is `none`; `failure?` is `none` while
  idle, with plaintext buffered (which remains readable), after orderly close, after abrupt truncation, after
  a malformed record, and after KeyUpdate; on a client-encrypted fatal alert of description 80, `failure?`
  returns and repeats `some (.refused .record (some 80))` and the following `read` replays the same typed
  refusal; on a refused handshake both accessors are `none`.
- `V11-released` — after `free`, every session operation other than `free` throws an `IO.Error` naming the
  exact `Tls.Server.<operation>` and the release; a second `Session.free` and `Context.free` do nothing;
  `Session.new` on the released context throws an `IO.Error` naming `Tls.Server.Session.new` and the release;
  freeing sessions after refusal, completion, clean close, and abrupt close is safe.
- `V12-reuse` — one context serves two sequential sessions and two interleaved sessions; freeing one
  interleaved session and then the context leaves the surviving session usable for `read`, `write`, and
  clean `shutdown`; repeated `Context.free` and `Session.free` are idempotent; `Session.new` on the freed
  context throws the canonical `IO.Error`; the case passes under `--valgrind` with zero definite and
  indirect leaks over the create, refusal, use, and free paths.
- `V13-import` — the server library modules `Tls.lean`, `Tls/Config.lean`, `Tls/Session.lean`,
  `Tls/Handshake.lean`, `Tls/Server.lean`, and `Tls/Policy.lean` contain no `Std.Async` or `LeanIn`, with
  the same search detecting `Std.Async` in the `Tls/Test/ServerMain.lean` carrier as an affirmative control;
  `Tls/Handshake.lean` imports only `Tls.Config`; and
  `nix develop "path:$PWD" -c lake env lean tests/server/ImportCheck.lean` compiles a module importing only
  `Tls.Handshake` and using its public types, proving `Tls.Handshake` is usable without `Tls.Server`.
- `V14-concurrent` — one immutable context with ALPN `h2` and `.require` serves a sequential seed-0
  control session on the main thread and then four dedicated OS-thread workers that concurrently call
  `Session.new` on the same context; each session completes a TLS 1.3 handshake, negotiates `h2`,
  echoes its own distinct 4096-byte seeded payload byte-for-byte against its own independent OpenSSL
  peer process, and closes cleanly. All five peers report `handshake=complete`, `alpn=h2`,
  `server_subject=CN=localhost`, `verify_result=0`, `sent_len=4096`, `echo_len=4096`, `echo_match=1`,
  `sent_shutdown=1`, `received_shutdown=1`, `stream=closed`, and `alert=0`. The runner checks the
  driver's thread-evidence file for four numeric worker thread ids distinct from each other and from
  `main_thread`, each worker's `session_new_thread` and `handshake_thread` equal to its `thread`,
  `barrier_participants=5`, payload seeds exactly 1–4, and numeric timestamps with `end >= start`. The
  case passes under `--valgrind` with zero definite and indirect leaks.

The server alert codes and verification observations recorded in the cases are the measured OpenSSL 3.5.8
baseline; the bridge classifies through the documented predicates (certificate absence or ERR 199,
verify-result groups, ERR `unexpected_eof`, ERR `protocol is shutdown`, captured alert descriptions), so
supported OpenSSL 3.5+ releases may change numeric details without changing the contract. `V14-concurrent`
is the measured concurrent shared-context rule: one immutable `Context` served four dedicated OS threads
calling `Session.new` concurrently over loopback against independent peers, each session completing a
handshake, its own distinct 4096-byte payload echo, and a clean close, with a sequential seed-0 control on
the same context, observed distinct OS-thread identities, and zero definite and indirect leaks under
`--valgrind`; the caller still serializes `Context.free` against `Session.new`, one session is still driven
by one caller at a time, and no claim is made about arbitrary thread counts, performance, or lock freedom.

Out-of-scope items for this cut are documented in `docs/server-session.md`: there is no server `abandon`;
no TLS 1.2 or earlier server session; no session tickets, resumption, 0-RTT, or post-handshake
authentication; no SNI-based selection or reporting, multiple certificates, or OCSP/CRL/certificate-status
configuration; and no negotiated cipher-suite or protocol-version accessors (`selectedAlpn` and
`peerSubject?` are the only negotiated/verified accessors).

## Behavior

- Native bridge behavior is established only by executed controls run against real peers: a peer
  whose certificate the control's trust configuration accepts, a peer whose certificate it must
  refuse, and, where ALPN is configured, a peer that negotiates the protocol. A build, an import,
  or a type check cannot stand in for that evidence.
- `Tls.Session.shutdown` reports what OpenSSL actually queued. `queued` is the only outcome that
  means a `close_notify` is in `takeOutput`; a want means the alert was not queued, and `refused`
  means the session produced none, so the close is abrupt. A want is never folded into a claimed
  close.
- `Tls.Session.abandon` is terminal for the send and queues no alert. OpenSSL offers no cancel for an
  in-flight send: dropping an encrypted record advances the TLS sequence and makes a later
  `close_notify` unparseable, so a clean close requires every encrypted record delivered. After
  `Session.abandon`, the caller still calls `Session.free`, the sole and idempotent native release.
- The library target's import closure contains no `LeanIn` and no `Std.Async`. The suite carrier
  `Tls/Test/Main.lean` is outside that target and imports `Std.Async.TCP` and `Std.Async.Timer`
  only to move bytes to the peer; its peer exchange is behavioral evidence for the sessions'
  protocols, not runtime-freedom evidence.
- The suite and bridge runner generate their credentials under a temporary directory and run the
  independent OpenSSL peer fixture `fixtures/bridge/peer.c` on `127.0.0.1`. The handshake runner does
  the same with `fixtures/handshake/peer.c`, a separate OpenSSL 3.5 QUIC-TLS process that exchanges
  handshake message bytes over a test-only framed loopback transport and shares no code with the
  Lean bridge. No private key is committed and no public network service is used.
- `Tls.Handshake` drives TLS 1.3 over phase-tagged handshake message bytes with no TLS record layer,
  memory BIO, socket, or application plaintext; its public surface has no QUIC-named API, and the
  library target's import closure contains no `LeanIn` or `Std.Async`. The handshake bridge requires
  OpenSSL 3.5.0 or later for `SSL_set_quic_tls_cbs`.
- The kernel-checked `Tls.Policy` invariants depend only on the axioms `Classical.choice`,
  `Quot.sound`, and `propext`. No axiom outside that set is admitted without a stated reason;
  `tests/policy/Check.lean` currently rejects every other axiom, including `sorryAx`.
- The standalone fail-closed control runner was dropped, and FC1–FC4 are not shipped. The stderr
  family lacked an affirmative control for its `C5 ok` suppression detector; the cleanup family
  did not affirm path absence while the path was still present.
- `Tls.Server` is TLS 1.3 only: its context fixes minimum and maximum protocol version to TLS 1.3, a
  TLS 1.2 or earlier ClientHello is refused `.refused .protocolVersion (some 70)` with peer alert 70, and
  no older version negotiates.
- The server session is runtime-free: `Tls.Server` and its `Context` and `Session` perform no I/O, open no
  socket, wait on no transport, call no Lean callback, and import no `Std.Async` or `LeanIn`; the caller
  owns the transport and moves ciphertext with `feed` and `takeOutput`. The conformance driver
  `Tls/Test/ServerMain.lean` is outside the library target and owns the loopback carrier socket.
- A `Context` is immutable after `Context.new` returns and is loaded once at listener startup; its
  configuration is never mutated by a session, and no per-session state is stored on the context. One
  `Context` may serve sequential and interleaved sessions and concurrent `Session.new` calls; each
  `Session` owns an independent `SSL` object and its own reference to the atomically refcounted native
  context, so live sessions remain usable after `Context.free`, and repeated `Context.free` and
  `Session.free` are idempotent. The caller serializes `Context.free` against `Session.new`, and a
  `Session` is still used by one caller at a time. `V14-concurrent` measures one immutable context shared
  by four dedicated OS threads calling `Session.new` concurrently against independent peers, each session
  completing a handshake, its own distinct 4096-byte payload echo, and a clean close, with a sequential
  seed-0 control on the same context, observed distinct OS-thread identities, and zero definite and
  indirect leaks under valgrind; no claim is made about arbitrary thread counts, performance, or lock
  freedom.
- Context validation is the single refusal point and happens before any handshake byte can exist:
  configuration shape and text checks run before any native call and are repeated at the native entry
  before `SSL_CTX` allocation; the native build then allocates `SSL_CTX` and sets the TLS 1.3 version
  bounds, verify mode, and context options, loads the certificate, the private key and key/certificate
  match, loads the trust store only when client-certificate verification is required, encodes the ALPN
  wire preference list, allocates the alert-state index and context wrapper, and installs the info,
  ALPN-select, and ClientHello callbacks. An allocation failure is `.refused .allocation none` and can
  be reported before an input-load refusal; a version-bounds failure is `.refused .setup none`. A
  `caFile` supplied while `requireClientCert = false` is refused as unused, and a host with no usable
  trust store still starts a non-mTLS server.
- Client-certificate verification is fail-closed when `requireClientCert = true`, against the platform trust
  store plus optional `caFile`: a missing certificate is `.peerCertificateRequired` (detected by certificate
  absence or ERR 199, not `verify_result`), untrusted chains are `.peerCertificateUntrusted`, expired and
  not-yet-valid are `.peerCertificateExpired`, and tampered or otherwise invalid verification is
  `.peerCertificateInvalid`, each with the associated alert from the captured outbound alert or the peer's
  fatal alert and a drained OpenSSL error queue. `peerSubject?` returns the RFC 2253 UTF-8 subject of a
  verified client certificate only, and `none` before completion, without mTLS, on any refusal, or for any
  unverified certificate.
- ALPN selection uses server preference: the first configured protocol the client offers is selected and
  reported by `selectedAlpn` only for a completed handshake with a valid configured UTF-8 protocol. An
  unmatched offer refuses `.noCommonAlpn (some 120)` with peer alert 120; a client omitting ALPN under
  `.allowNone` completes with `selectedAlpn = none`; under `.require` an absent or present-but-empty ALPN
  extension is refused `.noCommonAlpn (some 120)` before any ServerHello with raw alert `15030300020278`; a
  present-but-empty or malformed ALPN extension under `.allowNone` is refused
  `.refused .handshake (some 50)`. An empty `alpn` list is a setup refusal under `.require` and valid under
  `.allowNone`, where an offered protocol is refused alert 120 and an absent ALPN completes with `none`.
- `Session.shutdown` starts write-half closure: the first call closes the write half and every later `write`
  returns `.error .writeAfterShutdown`, including at an end offset; `queued` is the only outcome that places
  a `close_notify` in `takeOutput`, while `refused` queues none (for example before handshake completion),
  and reads, `feed`, `takeOutput`, and retried `shutdown` continue after local shutdown. Only the peer's
  `close_notify` yields `.ok .eof`; a transport that ends after `inputEof` without one yields
  `.error (.refused .truncated alert)` using OpenSSL's unexpected-EOF classification rather than a zero
  return alone, and is never reported as a clean close. Writes after receiving the peer's `close_notify` but
  before local `shutdown` are still accepted.
- Incoming TLS 1.3 KeyUpdate is transparent: `Tls.Server.Error` has no `keyUpdate` constructor, `read`
  consumes not-requested and update-requested KeyUpdates (returning application data when present and
  `wantRead` otherwise) without `failure?`, an answer to an update-requested KeyUpdate is queued with the next
  server `write` rather than on `read` or `shutdown`, and a completed `handshake` does not consume a
  post-handshake KeyUpdate. NewSessionTicket and session resumption are suppressed (zero tickets, session
  cache off, no resumption), renegotiation is disabled, and no post-handshake CertificateRequest is issued;
  the independent peer's renegotiation and ticket/resumption attempt confirms this.
- The server conformance command is `nix develop "path:$PWD" -c lake build tls-server-contract` followed by
  `nix develop "path:$PWD" -c bash tests/server/run.sh`; its independent peer `fixtures/server/peer.c` is a
  separate OpenSSL 3.5 client process sharing no code with the bridge, credentials are generated under a
  temporary directory, and traffic is loopback `127.0.0.1` only. The measured alert, verify-result, and
  record observations are the OpenSSL 3.5.8 baseline, while the contract is the classification predicates
  across the supported OpenSSL 3.5+ range; concurrent context sharing is measured by `V14-concurrent`
  (four dedicated OS threads on one immutable context against independent loopback peers with a sequential
  seed-0 control), while SNI selection, 0-RTT, and TLS 1.2 server behavior are not measured or provided.
- When a scenario exists, its file lives in this repository under `tests/`, and the command that
  runs it is recorded here with the scenario's ID. An executable check drives a public executable,
  names the actor and the boundary, and asserts its own outcome. It uses peers it starts itself or
  fakes; it never depends on a language model or a public network service.
