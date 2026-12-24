# sc-tls

A Lean 4 package that owns one OpenSSL session bridge and three runtime-free sessions: `Tls.Session`
drives a verified TLS record stream as a client, `Tls.Server` drives the server side of a TLS 1.3
record stream from a validated shared context, and `Tls.Handshake` drives a record-free TLS 1.3
handshake message by message. Any Lean runtime — plain blocking `IO`, a single-threaded carrier, or a
thread-pool executor — can drive any of them over bytes it already owns. A session performs no I/O: the
caller supplies bytes to it and takes bytes out, and the transport stays with the caller.
Verification is not optional; a session either completes with a verified peer or fails with the
check that refused it. Non-goals: **no socket**, **no runtime**, and **no pump**. The library never
opens, reads, or writes a socket, imports no concurrency runtime, and contains no loop that pumps a
session; each runtime's pump belongs to that runtime.

OpenSSL 3.5.0 or later is required; the bridge refuses to compile against an older OpenSSL.

## Platform trust store

A session verifies against the platform's trust store, plus `Tls.Config.caFile` when one is given. The platform
store is a CA file and a CA directory, each found separately:

1. The file is `SSL_CERT_FILE` when set, otherwise `OPENSSLDIR/cert.pem` as compiled into the linked OpenSSL.
2. The directory is `SSL_CERT_DIR` when set, otherwise `OPENSSLDIR/certs`. `SSL_CERT_DIR` may list several
   directories separated by `:`, each in OpenSSL's hashed layout.
3. When neither trust override is in effect (`SSL_CERT_FILE` and `SSL_CERT_DIR` unset, or ignored because the
   process runs with elevated privileges) and the compiled-in file yields no certificate, the first of these
   bundles that yields one is added. They are the files Go's `crypto/x509` probes on Linux
   ([`certFiles` in `root_linux.go`](https://github.com/golang/go/blob/go1.27.3/src/crypto/x509/root_linux.go#L9-L17)):
   `/etc/ssl/certs/ca-certificates.crt` (Debian, Ubuntu, Gentoo, NixOS),
   `/etc/pki/tls/certs/ca-bundle.crt` (Fedora, RHEL 6),
   `/etc/ssl/ca-bundle.pem` (openSUSE), `/etc/pki/tls/cacert.pem` (OpenELEC),
   `/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem` (CentOS, RHEL 7), and `/etc/ssl/cert.pem` (Alpine,
   macOS).

Step 3 matters because the OpenSSL a Lean executable links is usually not the host's. The static `libssl.a`
and `libcrypto.a` in Lean's toolchain come first on the link path, and their `OPENSSLDIR` is where that
OpenSSL was built: a `/nix/store` path on Linux, Homebrew's prefix on macOS. Without the fallback, a binary
deployed to a host without that path trusts no roots at all.

When the file yields no certificate, no directory exists, and there is no `caFile`, creating the session is
refused as `.setup`, rather than refusing every peer as `.untrustedCa` during the handshake. This is a breaking
change for eager consumers: a host with no usable store now fails at session creation (`Session.new` or
`Tls.Handshake.new`) instead of at the first handshake, so callers that create sessions eagerly must handle the
`.setup` refusal or supply a `caFile`. A
directory that exists but holds no certificates is not detected, so in that case the session is created and
every peer is refused.

Setting only one variable leaves the other location at its compiled-in default; set both to pin the roots a
deployment uses. As in OpenSSL, both variables are ignored in a process running with elevated privileges, such as
a setuid program: an elevated process therefore has neither trust override in effect, and step 3's fallback
applies to it exactly as it does when neither variable is set.

## Client identity

`Tls.Config` can carry `clientCertFile` and `clientKeyFile` paths for a PEM client certificate and its matching private key. Supply both or neither; setup rejects a one-sided pair.

The bridge loads the pair and checks that the private key matches the certificate. Certificate, key, and match failures return `.clientCertificate`, `.clientKey`, and `.clientKeyCheck`, respectively. With neither path set, sessions retain the server-only behavior.

`Tls.Session.hasIdentity` reports whether the created session carries a client identity.

Against a strict TLS 1.3 peer, a valid identity completes mutual TLS and the peer observes the configured certificate subject. Without an identity, the handshake can complete before the peer's `certificate_required` alert is returned as `.clientIdentityRequired` on the first terminal `read` result after any `wantRead` or `wantWrite` results. For TLS 1.2, a missing client certificate is reported as `.handshake` because the protocol does not distinguish that failure.

Post-handshake authentication is opt-in. `Tls.Config.postHandshakeAuth` defaults to `false`, which leaves the TLS 1.3 `post_handshake_auth` extension out of the ClientHello; a peer that still calls its post-handshake request API fails on its own side before anything is sent. Set it to `true` to advertise the extension, after which a TLS 1.3 peer may request a client identity after the handshake, either before any application data or after it has received the client's request. A session with a configured identity answers the request through the read path and queues the answer as output; a session without an identity reports the peer's `certificate_required` alert as `.clientIdentityRequired` from that `read`. Because the answer is queued rather than sent, drain `takeOutput` after every `read`, including one that reports `wantRead`, before waiting for the peer. The flag has no effect on TLS 1.2, which has no post-handshake authentication.

## Server-mode record session

`Tls.Server` is the server-side peer of `Tls.Session`: a record-stream server session over the same
OpenSSL memory-BIO bridge, re-exported from the root `Tls` module. It is TLS 1.3 only, requires
OpenSSL 3.5.0 or later, and is runtime-free: it opens no socket, waits on no transport, runs no pump,
calls no Lean callback, and imports no concurrency runtime. The caller owns the transport and moves
ciphertext through `feed` and `takeOutput`. A shared, validated, immutable `Context` holds the server
certificate chain and private key, the optional client-certificate trust extension, the server ALPN
preference list, and the no-ALPN policy; each accepted connection gets one `Session`. `Tls.Server`
is distinct from the record-free `Tls.Handshake` `.server` role, which exchanges handshake message
bytes without a record layer.

The shared outcome types `Tls.HandshakeStep`, `Tls.ReadOutcome`, `Tls.WriteOutcome`, and
`Tls.ShutdownOutcome` are reused; `Tls.Server` introduces no duplicates.

```lean
namespace Tls.Server

inductive AlpnPolicy where
  | allowNone
  | require

structure Config where
  serverCertFile : String
  serverKeyFile : String
  caFile : Option String := none
  requireClientCert : Bool := false
  alpn : Array String := #[]
  alpnPolicy : AlpnPolicy := .require

inductive Error where
  | refused (error : Tls.Error) (alert : Option UInt8)
  | serverCertificate
  | serverKey
  | serverKeyCheck
  | noCommonAlpn (alert : Option UInt8)
  | peerCertificateRequired (alert : Option UInt8)
  | peerCertificateUntrusted (alert : Option UInt8)
  | peerCertificateInvalid (alert : Option UInt8)
  | peerCertificateExpired (alert : Option UInt8)
  | writeAfterShutdown

def Error.alert? : Error → Option UInt8

opaque Context : Type
opaque Session : Type

def Context.new (cfg : Config) : IO (Except Error Context)
def Context.free (ctx : Context) : IO Unit
def Session.new (ctx : Context) : IO (Except Error Session)
def Session.handshake (s : Session) : IO (Except Error HandshakeStep)
def Session.feed (s : Session) (ciphertext : ByteArray) : IO (Except Error Unit)
def Session.inputEof (s : Session) : IO Unit
def Session.takeOutput (s : Session) : IO ByteArray
def Session.read (s : Session) (max : Nat) : IO (Except Error ReadOutcome)
def Session.write (s : Session) (plaintext : ByteArray) (offset : USize := 0)
  : IO (Except Error WriteOutcome)
def Session.shutdown (s : Session) : IO ShutdownOutcome
def Session.selectedAlpn (s : Session) : IO (Option String)
def Session.failure? (s : Session) : IO (Option Error)
def Session.peerSubject? (s : Session) : IO (Option String)
def Session.free (s : Session) : IO Unit

end Tls.Server
```

`Tls.Server.Error` tags are, in native order: 0 `refused`, 1 `serverCertificate`, 2 `serverKey`,
3 `serverKeyCheck`, 4 `noCommonAlpn`, 5 `peerCertificateRequired`, 6 `peerCertificateUntrusted`,
7 `peerCertificateInvalid`, 8 `peerCertificateExpired`, and 9 `writeAfterShutdown`. `Error.alert?`
returns the carried alert for tags 0 and 4–8 and `none` for tags 1–3 and 9. `Tls.Error` tags 0–12
and `Tls.Handshake.Error` tags 0–5 are unchanged.

**Setup and context.** `Context.new` validates configuration shape and text before any native call,
refusing `.refused .setup none` for an empty or NUL-containing `serverCertFile` or `serverKeyFile`,
an empty or NUL-containing `caFile`, a `caFile` supplied while `requireClientCert = false`, an
empty, comma-containing, NUL-containing, or over-255-byte ALPN entry, and an empty `alpn` list
under `.require`. Certificate, private-key, key-check, trust-store, ALPN, and allocation refusals
are typed before any handshake byte exists; a refused context yields no `Session`. The platform
trust store is probed only when `requireClientCert = true`.

**ALPN.** The server selects the first protocol in its configured preference list that the client
offered, and `selectedAlpn` reports a valid configured UTF-8 protocol only after a completed
handshake, `none` before completion, after a refusal, when `.allowNone` accepted an absent ALPN
extension, or when nothing was selected. An unmatched offer, or an absent or present-but-empty ALPN
extension under `.require`, is refused `.noCommonAlpn (some 120)` before ServerHello. A
present-but-empty ALPN extension under `.allowNone` is `.refused .handshake (some 50)`, and a
malformed ALPN list is `.refused .handshake (some 50)` under both policies. An empty `alpn` list is
valid only under `.allowNone`, where an offered protocol is refused `.noCommonAlpn (some 120)` and
an absent ALPN extension completes with `selectedAlpn = none`.

**Client certificates.** With `requireClientCert = true`, verification is fail-closed against the
platform trust store plus the optional `caFile`, with no hostname check and no post-handshake
authentication. A missing certificate is `.peerCertificateRequired` (alert 116), an untrusted chain
`.peerCertificateUntrusted` (alert 48), an expired or not-yet-valid certificate
`.peerCertificateExpired` (alert 45 or 42), and a malformed or otherwise invalid certificate
`.peerCertificateInvalid` with the observed alert. `peerSubject?` returns the verified subject in
RFC 2253 UTF-8 form only after a completed handshake that verified a client certificate, and `none`
before completion, without `requireClientCert`, or whenever no certificate was verified.

**Shutdown and close.** The first `shutdown` call closes the write half regardless of its outcome;
every later `write` returns `.error .writeAfterShutdown`, including at an offset at the end of the
buffer. `queued` places the server's `close_notify` in `takeOutput`; `wantRead`/`wantWrite` and
`refused` queue none. Reads, `feed`, `takeOutput`, and retried `shutdown` calls continue after local
shutdown. Only the peer's `close_notify` yields `.ok .eof`; `inputEof` on a stream that ended
without one yields `.error (.refused .truncated alert)`. Writes after the peer's `close_notify` but
before local shutdown are still accepted.

**KeyUpdate.** An incoming TLS 1.3 KeyUpdate is handled transparently; `Tls.Server.Error` has no
`keyUpdate` constructor. An answer to an update-requested KeyUpdate is queued with the next server
`write`, not on `read` or `shutdown`.

**Not provided.** No session resumption, session tickets, post-handshake authentication,
renegotiation, SNI selection or reporting, `abandon`, 0-RTT, OCSP or CRL, multiple certificates, or
negotiated cipher-suite or protocol-version accessors; `selectedAlpn` and `peerSubject?` are the
only negotiation accessors.

**Context lifetime and sharing.** A `Context` is immutable after `Context.new`; one context serves
sequential and interleaved sessions, and its native reference count is atomic, so live sessions
survive `Context.free`. `Context.free` and `Session.free` are idempotent. `Session.new` on a freed
context throws an `IO.Error` naming `Tls.Server.Session.new` and the release, and a call on a freed
session throws an `IO.Error` naming the operation (for example `Tls.Server.write`). The server
conformance case `V14-concurrent` measured one immutable context serving four dedicated OS threads
calling `Session.new` concurrently: each session completed a TLS 1.3 handshake, negotiated `h2`,
exchanged its own distinct 4096-byte payload byte-for-byte against its own independent OpenSSL
client process, and closed cleanly, while a sequential seed-0 control on the same context passed in
the same invocation; observed OS-thread identities were distinct from the main thread and from each
other, and valgrind reported zero definite and indirect leaks. The caller still serializes
`Context.free` against `Session.new`, and a `Session` is still used by one caller at a time; the
measurement makes no claim about other thread counts, performance, or lock freedom.

**Measured limits.** The want-state outcomes — `handshake` `wantOutput`, `read` `wantWrite`,
`write` `wantRead`/`wantWrite`, and `shutdown` `wantRead`/`wantWrite` — are defined by the shared
outcome types and the memory-BIO bridge but are not individually exercised by a server conformance
case. Alert codes and verify results are the OpenSSL 3.5.8 measured baseline; the classification
predicates are the contract across OpenSSL 3.5+. Server-mode TLS 1.2 behavior is not provided.

**Conformance.** Build and run the server contract:

```bash
nix develop "path:$PWD" -c lake build tls-server-contract
nix develop "path:$PWD" -c bash tests/server/run.sh
```

Filter with `--case <id>` (an unknown case exits 2); `--valgrind` checks zero definite and indirect
leaks, including `V14-concurrent`. The runner generates fresh credentials, compiles the independent
OpenSSL 3.5 client `fixtures/server/peer.c`, and runs the driver `Tls/Test/ServerMain.lean`, which
owns the loopback socket and pumps `Tls.Server` over it. Peer cases use `127.0.0.1`; `V14-concurrent`
runs four dedicated OS-thread workers in the driver, starts a sequential control peer and four
independent worker peers over loopback, and checks the driver's thread-evidence file. `--case
V14-concurrent` (optionally with `--valgrind`) runs that case alone. `V13-import` starts no peer,
listener, or loopback socket and instead inspects the library modules and compiles
`tests/server/ImportCheck.lean`. Scenario IDs V1–V14 are recorded in `AGENTS.md`, and per-case
assertions live in `tests/server/server.contract.md`.

## Record-free TLS 1.3 handshake session

`Tls.Handshake` drives a TLS 1.3 handshake without a TLS record layer, for a transport that moves
handshake message bytes itself. Like `Tls.Session`, it owns no socket, memory BIO, or application
plaintext, imports no concurrency runtime, and performs no I/O. Both roles require TLS 1.3.

`Tls.Handshake.Config` wraps the shared `Tls.Config` and adds:

```lean
structure Config where
  tls : Tls.Config
  role : Role := .client
  cipherSuites : Array CipherSuite := #[.aes128GcmSha256, .chacha20Poly1305Sha256]
  extensionPayload : ByteArray := ByteArray.empty
  serverCertFile : Option String := none
  serverKeyFile : Option String := none
```

`Role` is `.client` or `.server`; `CipherSuite` is `.aes128GcmSha256`,
`.chacha20Poly1305Sha256`, or `.aes256GcmSha384`.

- For `.client`, `tls.host` is the verified peer name, `tls.caFile` extends the platform trust store,
  `tls.clientCertFile` and `tls.clientKeyFile` are the optional local identity pair,
  `tls.alpn` is the offered protocol list and must be nonempty, and `tls.postHandshakeAuth` opts into
  post-handshake authentication. The server identity fields must be `none`.
- For `.server`, `serverCertFile` and `serverKeyFile` are the required local certificate and key
  pair, `tls.caFile` extends the same platform trust store used to verify the client certificate
  fail-closed, `tls.alpn` is the supported protocol list in preference order and must be nonempty,
  and the server selects the first configured entry the client offered. `tls.host` and
  `tls.postHandshakeAuth` are ignored, and the client identity fields (`tls.clientCertFile`,
  `tls.clientKeyFile`) must be `none`.
- The roles are credential-exclusive: supplying the other role's credential fields is refused as
  `.refused .setup none`. Both roles require a nonempty `cipherSuites` list, defaulting to
  AES-128-GCM-SHA256 then CHACHA20-POLY1305-SHA256; an empty list is refused `.setup`. Configuration
  validation, trust-store, `caFile`, identity-pair loading, and key checking follow the same
  `Tls.Config` policy as `Tls.Session`; server identity load or match failures return
  `.serverCertificate`, `.serverKey`, or `.serverKeyCheck`.

A session is opened by `Tls.Handshake.new (cfg : Config) : IO (Except Error Session)`.
`Tls.Handshake.feed (s : Session) (phase : Phase) (bytes : ByteArray) : IO (Except Error Unit)`
hands received handshake message bytes to `s`, `Tls.Handshake.drive (s : Session) : IO (Except Error Unit)`
advances the handshake without blocking, `Tls.Handshake.drain (s : Session) : IO (Array Event)` copies
and clears queued events, `Tls.Handshake.abort (s : Session) : IO Unit` discards queued events and
input and makes further protocol calls fail, and `Tls.Handshake.free (s : Session) : IO Unit` is the
only and idempotent native release, valid after `abort` or a terminal refusal. Calls on a released
session fail with an `IO.Error` naming the operation.

`Phase` names the four TLS phases: `plaintext`, `early`, `handshake`, and `application`. 0-RTT early
secrets are not implemented: feeding `early` or a phase other than the one the handshake currently
expects is refused as `.refused .handshake none` without queueing bytes or ending the session.
Outbound bytes are `Event.output` chunks tagged with their TLS phase; each chunk is a handshake
message fragment with no TLS record header, and outbound phases are nondecreasing in TLS order.

`Event.secret` carries each per-direction traffic secret as it is established, with its TLS phase,
TLS-named `Direction` (`clientToServer` or `serverToClient`), the negotiated `CipherSuite`, and raw
secret bytes. Handshake and application secrets are exported for both directions; secret length
follows the suite's hash (32 bytes for SHA-256 suites, 48 bytes for SHA-384).

`Event.complete` is queued once, only after the peer authenticated and the negotiated ALPN and
cipher suite were checked. It carries the negotiated ALPN `String`, the negotiated `CipherSuite`,
and the peer's opaque extension-0x39 payload as `Option ByteArray`: `none` when the peer sent no
such extension, `some bytes` when it did, including `some #[]` for a present-but-empty payload. The
payload is never interpreted and never exposed before authenticated completion. In both roles a peer
that selects no ALPN protocol, or a protocol outside the configured list, is refused as
`.refused .handshake` and emits no `Event.complete`. `Config.extensionPayload` is sent as the
extension's opaque bytes before completion; an empty local payload presents a zero-length extension,
because OpenSSL's TLS 1.3 handshake layer carries that extension for every session.
NewSessionTicket and resumption are suppressed and expose no event or state.

`Tls.Handshake.Error` reuses `Tls.Error` for configuration, verification, and handshake refusals and
pairs each refusal with the last outbound TLS alert code OpenSSL attempted to send, if any:
`refused (error : Tls.Error) (alert : Option UInt8)`. Server identity load or match failures are
`.serverCertificate`, `.serverKey`, and `.serverKeyCheck`; a server refusing a client that omitted
the required client certificate is `.peerCertificateRequired alert`; and an incoming application-phase
TLS 1.3 KeyUpdate is the distinct terminal `.keyUpdate` error (with `alert? = none`), detected by
per-phase handshake-message framing across arbitrary feed chunk boundaries. `Error.alert?` reports
the carried alert or `none`. Alert bytes never appear in drained handshake output, and a refusal
queues no `Event.complete`.

After `abort` or a terminal error, `feed` and `drive` fail with an `IO.Error` naming the operation;
`drain` after `abort` returns an empty array and after a terminal error returns only events queued
before it; `free` remains callable and idempotent. One caller serializes calls per session.

