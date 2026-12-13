# Repository test decisions

## Toolchain

- Run every command that needs the toolchain through the flake, never an activated shell:
  `nix develop "path:$PWD" -c lake build`, `nix develop "path:$PWD" -c lake exe <name>`, and
  `nix develop "path:$PWD" -c bash <scenario command>`. The shell provides the official Lean release that
  `lean-toolchain` names (4.35.0), `cc`, and OpenSSL's headers and libraries. Where the flake
  cannot be built, run the same commands with the toolchain `lean-toolchain` names and say which
  of the two ran.
- `nix develop "path:$PWD" -c lake build` builds the `Tls` library, which is the default target. The library
  target is the root module `Tls` plus the modules it imports (`Tls.Config`, `Tls.Session`) and the
  explicitly listed `Tls.Policy`; `Tls/Test/Main.lean` and everything under `tests/` are outside
  that target. An executable is built on demand, by name (`nix develop "path:$PWD" -c lake build tls-contract`
  or `nix develop "path:$PWD" -c lake exe tls-contract`), and its module is compiled only then.
- `lake build` is compilation evidence: the package loads and its Lean modules elaborate. It is
  not evidence that a session, a handshake, or a peer exchange behaves as claimed, and it
  exercises no OpenSSL call.
- The commands that produce the evidence are:
  - `nix develop "path:$PWD" -c lake exe tls-contract` — S1. A bare invocation runs `tests/suite/run.sh` and
    exits with its status.
  - `nix develop "path:$PWD" -c bash tests/suite/run.sh` — S1, the full suite from the shell. It runs C5, S6,
    S7, S9, S10, S11, S12, S13, S14, S15, and S16 directly and then the unchanged bridge driver as its own
    group. S16-fallback runs on Linux and Darwin; on any other host the full suite prints that it is not run.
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
  - `nix develop "path:$PWD" -c bash tests/bridge/run.sh` — C1–C8, the bridge contracts and their same-run
    positive controls.
  - `nix develop "path:$PWD" -c bash tests/bridge/run.sh --valgrind` — the bridge run under memcheck plus the
    64-exchange leak loop.
  - `nix develop "path:$PWD" -c lake env lean tests/policy/Check.lean` — P1, the policy transition control.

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
  only to move bytes to the peer; its peer exchange is behavioral evidence for the session's
  protocol, not runtime-freedom evidence.
- The suite generates its credentials under a temporary directory and runs the independent
  OpenSSL peer fixture `fixtures/bridge/peer.c` on `127.0.0.1`. No private key is committed and no
  public network service is used.
- The kernel-checked `Tls.Policy` invariants depend only on the axioms `Classical.choice`,
  `Quot.sound`, and `propext`. No axiom outside that set is admitted without a stated reason;
  `tests/policy/Check.lean` currently rejects every other axiom, including `sorryAx`.
- The standalone fail-closed control runner was dropped, and FC1–FC4 are not shipped. The stderr
  family lacked an affirmative control for its `C5 ok` suppression detector; the cleanup family
  did not affirm path absence while the path was still present.
- When a scenario exists, its file lives in this repository under `tests/`, and the command that
  runs it is recorded here with the scenario's ID. An executable check drives a public executable,
  names the actor and the boundary, and asserts its own outcome. It uses peers it starts itself or
  fakes; it never depends on a language model or a public network service.
