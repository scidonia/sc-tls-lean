# Roadmap: TLS for Lean

## What this is

A TLS package that owns one OpenSSL session bridge and runtime-free sessions, so that any Lean
runtime — a single-threaded carrier, a thread-pool executor, or plain blocking `IO` — can drive a
verified TLS stream or a record-free TLS 1.3 handshake without owning the crypto.

The record-stream session is the extraction of two implementations that share one design today:
`leanin/c/tls.c` with `LeanIn/Net/Tls.lean`, and `nats-lean/packages/transport-tls`. Both are an
OpenSSL session driven over memory BIOs: no socket, no callback into Lean, every call
non-blocking. The server-mode record session and the record-free handshake session are two further
runtime-free sessions over the same bridge and verification policy.

## Decisions

- **Session, not stream.** The package exposes a stateful session — `handshake`, `feed`, `read`,
  `write`, `take_output`, `shutdown`, `free` — and the socket stays with the caller. A session
  never performs I/O, which is what makes it usable from any runtime.
- **Verification is not optional.** A session either completes with a verified peer or fails with
  the check that refused it. There is no switch that disables verification.
- **ALPN is configured at session creation** and the negotiated protocol is reported. The HTTP/2
  work depends on this, so it lands here rather than in a consumer.
- **Pumps are out of scope.** The library imports no concurrency runtime: no `LeanIn`, no
  `Std.Async`. Each runtime's pump lives with that runtime; `examples/blocking/` is a reference
  pump over plain `IO` and is the proof that the session has no hidden runtime dependency.
- **Module namespace `Tls`**, so that no consumer owns the name.
- **`Tls.Session` is client mode only; server mode is `Tls.Server`.** `Tls.Session` remains the
  client-mode record-stream session. Server mode is the separate `Tls.Server` validated context and
  per-connection record session, so adding it does not change the client session API.
- **Record-free handshake session.** `Tls.Handshake` exposes a TLS 1.3 handshake session for a
  transport that carries its own record protection. It has client and server roles, no TLS record
  layer, and no socket, BIO, or application I/O. It exchanges phase-tagged handshake message bytes
  (`plaintext`, `early`, `handshake`, `application`), exports per-direction traffic secrets with
  the negotiated cipher suite, and reports the peer's opaque extension-0x39 payload only on
  authenticated completion. `Tls.Handshake` requires TLS 1.3 and OpenSSL 3.5.0 or later, shares
  `Tls.Config` verification policy and `Tls.Error` classification with `Tls.Session`, and adds
  server-role identity errors.
- **Server-mode record session.** `Tls.Server` exposes a validated immutable server `Context` and a
  per-connection record `Session` over the same OpenSSL memory-BIO bridge. It is TLS 1.3 only, selects
  ALPN by server preference with `.allowNone`/`.require`, verifies a required client certificate
  fail-closed against the platform trust store plus optional `caFile` and exposes the verified subject
  as RFC 2253 through `peerSubject?`, supports write-half shutdown and `.writeAfterShutdown`,
  distinguishes clean `close_notify` from `.refused .truncated`, and handles KeyUpdate transparently.
  Resumption, session tickets, post-handshake authentication, renegotiation, SNI selection/reporting,
  and `abandon` are not provided in this cut.
- **Evidence.** Where a profile would normally require a behavior contract, a new repository has
  no pre-fix behavior to fail against. Such an item states that and proves its outcome with
  executable checks, kernel-checked invariant modules, and conformance against independent peers.

## Interfaces

```lean
structure Config where
  host           : String
  caFile         : Option String := none
  clientCertFile : Option String := none
  clientKeyFile  : Option String := none
  alpn           : Array String := #[]

opaque Session : Type

def Session.new (cfg : Config) : IO (Except Error Session)
def Session.handshake (s : Session) : IO (Except Error HandshakeStep)
def Session.feed (s : Session) (ciphertext : ByteArray) : IO (Except Error Unit)
def Session.inputEof (s : Session) : IO Unit
inductive ReadOutcome
  | data (bytes : ByteArray)
  | eof
  | wantRead
  | wantWrite

inductive WriteOutcome
  | written (count : USize)
  | wantRead
  | wantWrite

inductive ShutdownOutcome
  | queued
  | wantRead
  | wantWrite
  | refused

def Session.read (s : Session) (max : Nat) : IO (Except Error ReadOutcome)
def Session.write (s : Session) (plaintext : ByteArray) (offset : USize := 0) : IO (Except Error WriteOutcome)
def Session.takeOutput (s : Session) : IO ByteArray
def Session.abandon (s : Session) : IO Unit
def Session.hasIdentity (s : Session) : IO Bool
def Session.negotiatedAlpn (s : Session) : IO (Option String)
def Session.shutdown (s : Session) : IO ShutdownOutcome
def Session.free (s : Session) : IO Unit
```

`clientCertFile` and `clientKeyFile` are PEM paths that must be supplied together; supplying one
without the other is `setup`, and a load that fails names the certificate, the key, or the key
check. With neither supplied, the session behaves exactly as it does today. `hasIdentity` reports
whether a session carried an identity.

`abandon` reports that the caller is giving up an in-flight send. From then on `shutdown` reports
`refused` and queues no alert, so the caller records an abrupt close rather than one the peer cannot
parse. A session whose output was all delivered is unaffected: `shutdown` still reports `queued` and
the peer observes `close_notify`.

`Error` keeps the existing constructor order and gains `clientCertificate`, `clientKey`,
`clientKeyCheck`, and `clientIdentityRequired` after it, so the native tag order documented in
`c/openssl.c` stays stable.

`HandshakeStep` distinguishes "complete" from "wants more ciphertext in" and "has ciphertext to
send out", so a pump never blocks. Concurrency contract: a caller serialises calls into one
session; it may use one direction at a time per session, and `Policy` states when a stream ends
cleanly and when it is truncated.

### Record-free handshake session

`Tls.Handshake` is the TLS 1.3-only handshake session in `Tls/Handshake.lean`; `README.md`
documents its caller contract. Its public surface is:

```lean
namespace Tls.Handshake

inductive Phase where
  | plaintext
  | early
  | handshake
  | application
inductive Role where
  | client
  | server
inductive Direction where
  | clientToServer
  | serverToClient
inductive CipherSuite where
  | aes128GcmSha256
  | chacha20Poly1305Sha256
  | aes256GcmSha384

structure Secret where
  phase : Phase
  direction : Direction
  suite : CipherSuite
  bytes : ByteArray

structure Complete where
  alpn : String
  suite : CipherSuite
  extensionPayload : Option ByteArray

inductive Event where
  | output (phase : Phase) (bytes : ByteArray)
  | secret (secret : Secret)
  | complete (complete : Complete)

inductive Error where
  | refused (error : Tls.Error) (alert : Option UInt8)
  | keyUpdate
  | serverCertificate
  | serverKey
  | serverKeyCheck
  | peerCertificateRequired (alert : Option UInt8)

def Error.alert? : Error → Option UInt8

structure Config where
  tls : Tls.Config
  role : Role := .client
  cipherSuites : Array CipherSuite := #[.aes128GcmSha256, .chacha20Poly1305Sha256]
  extensionPayload : ByteArray := ByteArray.empty
  serverCertFile : Option String := none
  serverKeyFile : Option String := none

opaque Session : Type

def new (cfg : Config) : IO (Except Error Session)
def feed (s : Session) (phase : Phase) (bytes : ByteArray) : IO (Except Error Unit)
def drive (s : Session) : IO (Except Error Unit)
def drain (s : Session) : IO (Array Event)
def abort (s : Session) : IO Unit
def free (s : Session) : IO Unit
```

Both roles require TLS 1.3 and a nonempty `tls.alpn`; `cipherSuites` defaults to
AES-128-GCM-SHA256 then CHACHA20-POLY1305-SHA256, and an empty list is refused `setup`. The client
role verifies `tls.host` and carries an optional client identity pair. The server role requires
`serverCertFile` and `serverKeyFile` and verifies the client certificate fail-closed against the
platform trust store plus `tls.caFile`, with no hostname check, ignoring `tls.host` and
`tls.postHandshakeAuth`. Sessions exchange phase-tagged `Event.output` fragments with no TLS record
headers, export per-direction `Event.secret` values, and emit the single authenticated
`Event.complete` carrying the negotiated ALPN, cipher suite, and peer extension-0x39 payload.
`Error.refused` pairs a `Tls.Error` with the last outbound alert code, `Error.keyUpdate` is the
distinct terminal application-phase KeyUpdate refusal, and the server-role identity refusals and
`peerCertificateRequired` are separate constructors. `abort` clears queued events and makes further
protocol calls fail; `free` is the only and idempotent native release.

### Server-mode record session

`Tls.Server` is the TLS 1.3-only server-side record session in `Tls/Server.lean`; `README.md`
documents its caller contract and `docs/server-session.md` records its design. Its public surface
is:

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

The context is created once with `Context.new`; configuration shape and text checks refuse
configuration errors before any native call, and certificate, key, key-check, trust-store, ALPN,
and allocation refusals happen before any handshake byte can exist. A refused context yields no
`Session`. `Tls.Server.Error` tags 0–9 are `refused`, `serverCertificate`, `serverKey`,
`serverKeyCheck`, `noCommonAlpn`, `peerCertificateRequired`, `peerCertificateUntrusted`,
`peerCertificateInvalid`, `peerCertificateExpired`, and `writeAfterShutdown`; `Error.alert?`
reports the carried alert for tags 0 and 4–8. `Tls.Error` tags 0–12 and `Tls.Handshake.Error` tags
0–5 are unchanged.

ALPN selection uses server preference: the first configured protocol the client offers is
selected, `selectedAlpn` reports a configured UTF-8 protocol only after a completed handshake, and
unmatched offers or an absent or present-but-empty ALPN extension under `.require` refuse
`.noCommonAlpn (some 120)` before ServerHello. Client-certificate verification is fail-closed
only when `requireClientCert = true`, against the platform trust store plus optional `caFile`, with
no hostname check; missing, untrusted, expired/not-yet-valid, and malformed certificates are
`.peerCertificateRequired`, `.peerCertificateUntrusted`, `.peerCertificateExpired`, and
`.peerCertificateInvalid`, and `peerSubject?` exposes the verified subject in RFC 2253 UTF-8 form
only after completed verification.

`Session.shutdown` closes the write half on the first call; later writes return
`.error .writeAfterShutdown`, `queued` puts `close_notify` in `takeOutput`, and only a peer
`close_notify` yields `.ok .eof` while `inputEof` without one yields `.error (.refused .truncated
alert)`. Incoming KeyUpdate is transparent (`Tls.Server.Error` has no `keyUpdate`), answered with
the next server write. Resumption, session tickets, post-handshake authentication, renegotiation,
SNI selection/reporting, `abandon`, 0-RTT, OCSP/CRL, multiple certificates, and negotiated
cipher-suite or protocol-version accessors are not provided.

A `Context` is immutable after creation, refcounted atomically, and serves sequential and
interleaved sessions; live sessions survive `Context.free`, and frees are idempotent.
`V14-concurrent` measured one immutable context serving four dedicated OS threads calling
`Session.new` concurrently, each session completing a TLS 1.3 handshake, negotiating `h2`,
exchanging its own distinct 4096-byte payload byte-for-byte against its own independent OpenSSL
client process, and closing cleanly, with a sequential seed-0 control on the same context passing
in the same invocation; observed OS-thread identities were distinct from the main thread and from
each other, and valgrind reported zero definite and indirect leaks. The caller still serializes
`Context.free` against `Session.new`, and a `Session` is still used by one caller at a time; the
measurement makes no claim about other thread counts, performance, or lock freedom. Handshake
`wantOutput`, read `wantWrite`, write `wantRead`/`wantWrite`, and shutdown
`wantRead`/`wantWrite` are defined by the outcome types and bridge but are not individually
exercised by a V case; alert codes and verify results are the OpenSSL 3.5.8 baseline while the
classification predicates are the contract.

Conformance: `nix develop "path:$PWD" -c lake build tls-server-contract` then
`nix develop "path:$PWD" -c bash tests/server/run.sh` (filter with `--case <id>`; `--valgrind`
checks leaks, including `V14-concurrent`). The independent OpenSSL 3.5 client is
`fixtures/server/peer.c`, the loopback driver is `Tls/Test/ServerMain.lean`, `V14-concurrent`
runs four dedicated OS-thread workers in the driver, starts a sequential control peer and four
independent worker peers over loopback, and checks the driver's thread-evidence file, while
`V13-import` runs no peer or loopback socket. Scenario IDs V1–V14 are recorded in `AGENTS.md` and
the per-case contracts in `tests/server/server.contract.md`.

## Release plan

Version 0.4.0 closes the two open issues. `#10` adds an optional client identity so a session can
present mTLS credentials. `#8` gets an explicit abandon path: a caller that gives up a send records
an abrupt close instead of one the peer cannot parse, and the measured OpenSSL limit that rules out
a clean close after a skipped record is documented.

The close change is additive: a caller that abandons a send calls `Session.abandon`, after which
`shutdown` reports `refused` and queues no alert. A measurement on OpenSSL 3.5.9 shows why no
stronger promise is possible: once a record is encrypted, dropping it advances the sender's TLS
sequence and the peer rejects the next `close_notify` with a record-layer failure, and OpenSSL
offers no cancel or rewind. `README.md`, `AGENTS.md`, and the suite's scenario identifiers are
updated with the interfaces they describe.

Tagging `v0.4.0` on `main` follows the merge of this work; the tag is not part of the branch.

The extraction items T0–T5 landed through v0.3.0.

| id | item | depends on | profile |
| --- | --- | --- | --- |
| R1 | Optional client identity for mTLS (#10) | — | Assurance |
| R2 | Abandoned write, orderly close (#8) | — | Standard |
| R3 | Release 0.4.0 | R1, R2 | Focused |

R1 and R2 both edit the bridge, the session, the suite driver, the peer fixture, `AGENTS.md`, and
`examples/blocking/BlockingPump.lean`. They are independent, so neither depends on the other; they
land in that order.

## Consumer

The HTTP client (`sc-http-lean`) consumes this package in both of its runtime adapters for
`https`. `sc-http-lean#60` is blocked on the client identity seam and pins the release tag that
carries it. That work is not an item of this roadmap. A transport that carries its own record
protection consumes the record-free `Tls.Handshake` session instead of `Tls.Session`.

```text
{
  "version": 2,
  "amendments": [
    {
      "revision": 2,
      "source": "#proposal",
      "reason": "R1's four appended Tls.Error constructors break the exhaustive match in examples/blocking/BlockingPump.lean; R1 updates that match as a required caller, and R2 later edits the same file for the close API.",
      "changes": [
        {
          "item": "R1",
          "field": "ownedPaths",
          "kind": "ownership",
          "from": [
            "Tls/Config.lean",
            "Tls/Session.lean",
            "c/openssl.c",
            "Tls/Test/Main.lean",
            "tests/suite/run.sh",
            "tests/bridge/run.sh",
            "fixtures/bridge/peer.c",
            "AGENTS.md",
            "README.md"
          ],
          "to": [
            "Tls/Config.lean",
            "Tls/Session.lean",
            "c/openssl.c",
            "Tls/Test/Main.lean",
            "tests/suite/run.sh",
            "tests/bridge/run.sh",
            "fixtures/bridge/peer.c",
            "AGENTS.md",
            "README.md",
            "examples/blocking/BlockingPump.lean"
          ],
          "basis": "shared-surface"
        }
      ]
    },
    {
      "revision": 3,
      "source": "#user",
      "reason": "A measured OpenSSL probe shows a record boundary is insufficient: dropping an encrypted-but-unsent record advances the sender's TLS sequence, so the later close_notify is rejected with bad record mac, and no cancel API exists. R2 narrows to an explicit abandon path that reports the abrupt close and documents the limit; the record-aligned takeOutput and sent-byte accounting are dropped.",
      "changes": [
        {
          "item": "R2",
          "field": "evidence",
          "kind": "criterion",
          "from": [
            "`S12-boundary`: with the peer not reading, a large write is abandoned at a record boundary, `acknowledgeOutput` reports the whole record sent, `shutdown` reports `queued`, and the peer then reads the client's `close_notify` and reports a clean end",
            "`S12-partial`: the same write is abandoned mid-record, `shutdown` reports `refused`, and the peer reports a truncated stream, which is the affirmative control that the clean-close assertion is not vacuous",
            "`S1`-`S11` and `C1`-`C8` unchanged; `examples/blocking` acknowledges each record it takes and still completes its exchange",
            "the suite's strict peer asserts `received_shutdown=1` for `S12-boundary` and `received_shutdown=0` with no alert for `S12-partial`"
          ],
          "to": [
            "`S12-abandon`: with encrypted output outstanding and the peer not reading, the caller calls `Session.abandon`; the following `shutdown` reports `refused` and queues no alert, and the strict peer observes a truncated stream with `received_shutdown=0`",
            "`S10-close` unchanged: when every encrypted record was delivered, `shutdown` reports `queued` and the peer observes `close_notify`, the positive control that a clean close is still reported when it is real",
            "`S1`-`S11` and `C1`-`C8` unchanged; `examples/blocking` builds and completes its exchange after repairing the pre-existing `shutdown` match",
            "documentation states the measured limit: no OpenSSL cancel, and a skipped encrypted record makes a later `close_notify` unparseable"
          ]
        },
        {
          "item": "R2",
          "field": "outcome",
          "kind": "criterion",
          "from": "`takeOutput` hands out one whole TLS record at a time and a caller reports how many of that record's bytes the transport accepted. A caller whose deadline abandons an in-flight send can then close cleanly when the transport sits at a record boundary: `shutdown` queues `close_notify` and the peer observes an orderly end. When the abandoned send left a partial record, the session reports an abrupt close and the peer observes truncation; no path reports a clean close for an alert the peer cannot parse.",
          "to": "A caller that abandons an in-flight send tells the session with `Session.abandon`; from then on `shutdown` reports `refused` and queues no alert, so the caller records an abrupt close instead of claiming one. A session whose encrypted output was all delivered still reports `queued`, and the peer observes `close_notify`. The session and its documentation state the measured limit: OpenSSL cannot cancel a send, and dropping an encrypted record breaks the TLS sequence so no later alert parses."
        }
      ]
    }
  ],
  "collector": "dag/release-0.4.0",
  "base": "origin/main",
  "merge": "merge",
  "delivery": "branch",
  "ci": "advisory",
  "gate": "nix develop \"path:$PWD\" -c bash -c 'lake build && lake exe tls-contract && lake env lean tests/policy/Check.lean'",
  "interfaces": [
    {
      "id": "IDENTITY",
      "name": "optional client certificate and key, with typed identity refusals",
      "owner": "R1",
      "surface": [
        "Tls/Config.lean",
        "Tls/Session.lean",
        "c/openssl.c"
      ]
    },
    {
      "id": "RECORD-CLOSE",
      "name": "the abandon path and the close outcome",
      "owner": "R2",
      "surface": [
        "Tls/Session.lean",
        "c/openssl.c"
      ]
    }
  ],
  "settlements": [],
  "items": [
    {
      "id": "R1",
      "title": "Optional client identity for mTLS",
      "outcome": "A `Config` can carry a PEM client certificate and its matching private key; the bridge loads the pair into the session context and checks that it matches, so a peer that requires a client certificate completes the handshake and observes that identity, while a configuration without one keeps today's server-only behaviour. A failed certificate load, key load, or key check is a typed refusal naming the step, and a session reports whether an identity is configured.",
      "dependsOn": [],
      "ownedPaths": [
        "Tls/Config.lean",
        "Tls/Session.lean",
        "c/openssl.c",
        "Tls/Test/Main.lean",
        "tests/suite/run.sh",
        "tests/bridge/run.sh",
        "fixtures/bridge/peer.c",
        "AGENTS.md",
        "README.md",
        "examples/blocking/BlockingPump.lean"
      ],
      "overlap": "serialize",
      "order": 1,
      "overlapNote": "The bridge, the session, the suite driver, the peer fixture, and AGENTS.md are shared with R2; R1 lands first.",
      "profile": "Assurance",
      "workflow": "build-first",
      "evidence": [
        "`S11-mtls`: a peer started with `--require-client-cert <ca>` completes the handshake for a session carrying the CA-issued client certificate and key, and its output names the observed client certificate subject; the same peer refuses a session with no identity with the typed identity error",
        "`S11-key-check`: a certificate paired with a different private key is refused at setup with the typed key-check error, and the peer receives no handshake byte",
        "`C1`-`C8` and `S1`-`S10` unchanged: server trust, ALPN, close, session, and write-order cases pass without modification",
        "the memcheck bridge run over create, use, and free with an identity reports no definite or indirect leak"
      ],
      "commit": "tls: carry an optional client certificate and key for mTLS"
    },
    {
      "id": "R2",
      "title": "Abandoned write, honest close",
      "outcome": "A caller that abandons an in-flight send tells the session with `Session.abandon`; from then on `shutdown` reports `refused` and queues no alert, so the caller records an abrupt close instead of claiming one. A session whose encrypted output was all delivered still reports `queued`, and the peer observes `close_notify`. The session and its documentation state the measured limit: OpenSSL cannot cancel a send, and dropping an encrypted record breaks the TLS sequence so no later alert parses.",
      "dependsOn": [],
      "ownedPaths": [
        "Tls/Session.lean",
        "c/openssl.c",
        "Tls/Test/Main.lean",
        "tests/suite/run.sh",
        "tests/bridge/run.sh",
        "fixtures/bridge/peer.c",
        "examples/blocking/BlockingPump.lean",
        "AGENTS.md"
      ],
      "overlap": "serialize",
      "order": 2,
      "overlapNote": "The bridge, the session, the suite driver, the peer fixture, and AGENTS.md are shared with R1; R2 lands second.",
      "profile": "Standard",
      "workflow": "build-first",
      "evidence": [
        "`S12-abandon`: with encrypted output outstanding and the peer not reading, the caller calls `Session.abandon`; the following `shutdown` reports `refused` and queues no alert, and the strict peer observes a truncated stream with `received_shutdown=0`",
        "`S10-close` unchanged: when every encrypted record was delivered, `shutdown` reports `queued` and the peer observes `close_notify`, the positive control that a clean close is still reported when it is real",
        "`S1`-`S11` and `C1`-`C8` unchanged; `examples/blocking` builds and completes its exchange after repairing the pre-existing `shutdown` match",
        "documentation states the measured limit: no OpenSSL cancel, and a skipped encrypted record makes a later `close_notify` unparseable"
      ],
      "commit": "tls: report an abandoned write as an abrupt close"
    },
    {
      "id": "R3",
      "title": "Release 0.4.0",
      "outcome": "At the collector tip the package declares version 0.4.0, the release commit changes only the package manifest, and the full gate is green on that commit, so an annotated tag on the merged `main` publishes exactly the tree the gate covered.",
      "dependsOn": [
        "R1",
        "R2"
      ],
      "consumes": [
        "IDENTITY",
        "RECORD-CLOSE"
      ],
      "ownedPaths": [
        "lakefile.lean"
      ],
      "profile": "Focused",
      "workflow": "build-first",
      "evidence": [
        "`nix develop \"path:$PWD\" -c bash -c 'lake build && lake exe tls-contract && lake env lean tests/policy/Check.lean'` is green on the release commit",
        "the release commit changes only `lakefile.lean`, and the manifest reports `0.4.0`",
        "`git log --oneline` shows `release: 0.4.0` as the only commit past the last merged item"
      ],
      "commit": "release: 0.4.0"
    }
  ]
}
```

## Server-mode record session

`Tls.Session` is client mode only. HTTP servers need a runtime-free server-side record session to
terminate TLS for HTTP/1.1, HTTP/2 and WebSocket connections without an external proxy
(sc-http-lean#238). The work is one design record fixing the public contract and error vocabulary
after a disposable OpenSSL spike and downstream consumer review, the server-mode record session
implementation with conformance contracts against an independent OpenSSL client, and the
reader-facing documentation pass verifying every advertised claim and correcting the design
record's allocation-order wording against the merged bridge and the stale server-load wording in
AGENTS.md and the server-context bridge comment in c/openssl.c. The three items are serialized by
consumption: the design fixes the API and error vocabulary, the implementation produces the surface
and its conformance contracts, and documentation advertises the route only after those contracts
are pinned.

```json
{
  "version": 2,
  "amendments": [
    {
      "revision": 2,
      "source": "#proposal",
      "reason": "S1 wiki stage found docs/server-session.md allocation-order wording and the Tls/Server.lean Context.new docstring disagree with the merged bridge allocation order; S2 documentation pass owns the wording correction, and README/ROADMAP documentation",
      "changes": [
        {
          "item": "S2",
          "field": "ownedPaths",
          "kind": "ownership",
          "from": [
            "README.md",
            "ROADMAP.md"
          ],
          "to": [
            "README.md",
            "ROADMAP.md",
            "docs/server-session.md",
            "Tls/Server.lean"
          ],
          "basis": "boundary"
        }
      ]
    },
    {
      "revision": 3,
      "source": "#proposal",
      "reason": "S2 wiki stage found two stale AGENTS.md claims (native-load order allocation wording; V13-import not loopback) outside S2's initial ownership; S2 corrects those documentation claims against merged c/openssl.c and tests/server/run.sh with no behavior change",
      "changes": [
        {
          "item": "S2",
          "field": "ownedPaths",
          "kind": "ownership",
          "from": [
            "README.md",
            "ROADMAP.md",
            "docs/server-session.md",
            "Tls/Server.lean"
          ],
          "to": [
            "README.md",
            "ROADMAP.md",
            "docs/server-session.md",
            "Tls/Server.lean",
            "AGENTS.md"
          ],
          "basis": "shared-surface"
        }
      ]
    },
    {
      "revision": 4,
      "source": "#proposal",
      "reason": "S2 wiki stage found the sctls_srv_ctx_new comment in c/openssl.c still states the retired certificate-first load order and omits early SSL_CTX/allocation refusals; S2 corrects that comment only against merged c/openssl.c",
      "changes": [
        {
          "item": "S2",
          "field": "ownedPaths",
          "kind": "ownership",
          "from": [
            "README.md",
            "ROADMAP.md",
            "docs/server-session.md",
            "Tls/Server.lean",
            "AGENTS.md"
          ],
          "to": [
            "README.md",
            "ROADMAP.md",
            "docs/server-session.md",
            "Tls/Server.lean",
            "AGENTS.md",
            "c/openssl.c"
          ],
          "basis": "shared-surface"
        }
      ]
    }
  ],
  "collector": "dag-server-tls",
  "base": "766d720d0cc55416b634772b192f807265c2e6c2",
  "merge": "merge",
  "delivery": "branch",
  "ci": "advisory",
  "gate": "nix develop \"path:$PWD\" -c bash -c 'lake build tls-contract && { test ! -f tests/server/run.sh || { lake build tls-server-contract && bash tests/server/run.sh; }; } && bash tests/suite/run.sh && bash tests/bridge/run.sh && bash tests/handshake/run.sh && lake env lean tests/policy/Check.lean'",
  "interfaces": [
    {
      "id": "SRVDESIGN",
      "name": "server-mode record session public API, error vocabulary, and C bridge design",
      "owner": "D0",
      "surface": [
        "docs/server-session.md"
      ]
    },
    {
      "id": "SRVAPI",
      "name": "server-mode record session public surface and native bridge",
      "owner": "S1",
      "surface": [
        "Tls/Server.lean",
        "c/openssl.c"
      ]
    }
  ],
  "settlements": [
    {
      "interface": "SRVDESIGN",
      "commit": "02398b3f172b27efa0fbec1545b4a672a2f04474",
      "reason": "D0 design record merged with both downstream reviews closed"
    },
    {
      "interface": "SRVAPI",
      "commit": "541d1a953e6d0055b54e0e9ab09f0e23cb70f818",
      "reason": "S1 server-mode record session implementation and conformance suite merged"
    }
  ],
  "items": [
    {
      "id": "D0",
      "title": "Design server record-session contract",
      "outcome": "A committed design record in docs/server-session.md fixes the server-mode record session's public API (validated server context, per-connection session operations, ALPN selection and no-ALPN policy, optional fail-closed client-certificate verification, verified peer identity, write-half shutdown and truncation outcomes, typed error vocabulary), the C bridge mapping and tag-order constraints, and the independent-peer conformance driver shape; a disposable OpenSSL spike confirms server-mode memory-BIO mechanics, and both downstream consumers (sc-http-lean and leanin-quic) reviewed the draft with no unresolved objection.",
      "dependsOn": [],
      "ownedPaths": [
        "docs/server-session.md"
      ],
      "profile": "Standard",
      "workflow": "build-first",
      "branch": "wi/d0-design",
      "evidence": [
        "docs/server-session.md committed with the decided API, error taxonomy, C bridge mapping, ALPN and client-certificate policy, shutdown and truncation outcomes, and open-question closure",
        "disposable spike observations of a server-mode OpenSSL record session over memory BIOs: TLS 1.3 handshake roles, ALPN server selection and no-common refusal, client-certificate verify modes, verified client subject access, close_notify versus abrupt EOF, and KeyUpdate behaviour",
        "downstream review record: sc-http-lean and leanin-quic responses to the API draft, with every requested change resolved or recorded as out of scope"
      ],
      "commit": "tls: design the server-mode record session"
    },
    {
      "id": "S1",
      "title": "Implement server-mode record session",
      "outcome": "The package provides a validated server context and per-connection runtime-free record session (Tls.Server) that completes a TLS 1.3 server handshake against an independent OpenSSL client, selects ALPN from the server preference list with a configurable no-ALPN policy, optionally verifies a client certificate fail-closed and exposes the verified subject, carries full-duplex application records through read, write, and write-half shutdown, and reports typed setup, ALPN, identity, handshake, close_notify, and truncation outcomes; server identity refusals occur before any handshake byte and existing client behaviour is unchanged.",
      "dependsOn": [
        "D0"
      ],
      "consumes": [
        "SRVDESIGN"
      ],
      "ownedPaths": [
        "c/openssl.c",
        "Tls/Server.lean",
        "Tls.lean",
        "lakefile.lean",
        "Tls/Test/",
        "fixtures/server/",
        "tests/server/",
        "AGENTS.md"
      ],
      "profile": "Assurance",
      "workflow": "build-first",
      "branch": "wi/s1-server-session",
      "evidence": [
        "the server conformance driver runs the public server session against an independent OpenSSL client peer over loopback and proves handshake, bidirectional records, write-half shutdown with close_notify, and clean close versus abrupt truncation",
        "server context setup refusals for missing, malformed, and mismatched certificate or key pairs occur before any handshake byte, with complete-pair and no-client-auth controls",
        "ALPN server preference selection, no-common-protocol refusal, and the configurable no-ALPN policy are each observed against an independent client, with selected-protocol reporting",
        "client-certificate verification rows cover required-and-trusted, untrusted, expired, and missing client certificates fail-closed, with verified client subject reporting and a trusted control",
        "unchanged client suite, bridge, handshake, server suite, and policy invariant checks are green on the item commit"
      ],
      "commit": "tls: add the server-mode record session"
    },
    {
      "id": "S2",
      "title": "Document server record session and verify advertised claims",
      "outcome": "README.md and ROADMAP.md document the server-mode record session's public API, error vocabulary, ALPN and client-certificate policy, conformance commands, and limits; every advertised route and status claim matches a pinned conformance contract, the record-free handshake documentation remains accurate, and the full gate is green on the collector tip.",
      "dependsOn": [
        "S1"
      ],
      "consumes": [
        "SRVAPI"
      ],
      "ownedPaths": [
        "README.md",
        "ROADMAP.md",
        "docs/server-session.md",
        "Tls/Server.lean",
        "AGENTS.md",
        "c/openssl.c"
      ],
      "profile": "Standard",
      "workflow": "build-first",
      "branch": "wi/s2-docs",
      "evidence": [
        "every README and ROADMAP claim about the server session is checked against the public API and an executed server conformance case",
        "documentation states the measured limits and keeps client and record-free handshake statements accurate",
        "the full gate including the server suite is green on the collector tip, and the DAG plan block in ROADMAP.md is preserved"
      ],
      "commit": "docs: document the server-mode record session"
    }
  ]
}
```
