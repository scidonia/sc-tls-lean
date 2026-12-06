# Roadmap: TLS for Lean

## What this is

A TLS package that owns one OpenSSL session bridge and a runtime-free session, so that any Lean
runtime — a single-threaded carrier, a thread-pool executor, or plain blocking `IO` — can drive a
verified TLS stream without owning the crypto.

The package is the extraction of two implementations that share one design today:
`leanin/c/tls.c` with `LeanIn/Net/Tls.lean`, and `nats-lean/packages/transport-tls`. Both are an
OpenSSL session driven over memory BIOs: no socket, no callback into Lean, every call
non-blocking.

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
- **Client mode only** for now. The bridge is structured so server mode can be added without
  changing the session API.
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
def Session.acknowledgeOutput (s : Session) (sent : USize) : IO Unit
def Session.hasIdentity (s : Session) : IO Bool
def Session.negotiatedAlpn (s : Session) : IO (Option String)
def Session.shutdown (s : Session) : IO ShutdownOutcome
def Session.free (s : Session) : IO Unit
```

`clientCertFile` and `clientKeyFile` are PEM paths that must be supplied together; supplying one
without the other is `setup`, and a load that fails names the certificate, the key, or the key
check. With neither supplied, the session behaves exactly as it does today. `hasIdentity` reports
whether a session carried an identity.

`takeOutput` returns exactly one whole TLS record, and an empty array when none is pending. The
caller reports how many bytes of that record the transport accepted with `acknowledgeOutput`;
`shutdown` reports `queued` only when the last taken record was fully acknowledged as sent, and
reports `refused` when an abandoned send left a partial record, because a peer cannot parse an
alert that continues a partial record.

`Error` keeps the existing constructor order and gains `clientCertificate`, `clientKey`,
`clientKeyCheck`, and `clientIdentityRequired` after it, so the native tag order documented in
`c/openssl.c` stays stable.

`HandshakeStep` distinguishes "complete" from "wants more ciphertext in" and "has ciphertext to
send out", so a pump never blocks. Concurrency contract: a caller serialises calls into one
session; it may use one direction at a time per session, and `Policy` states when a stream ends
cleanly and when it is truncated.

## Release plan

Version 0.4.0 closes the two open issues. `#10` adds an optional client identity so a session can
present mTLS credentials. `#8` makes an abandoned in-flight write able to end in an orderly close
when the transport is at a record boundary, and makes the session report an abrupt close instead of
claiming one it did not produce.

The close change is a breaking API change: `takeOutput` hands out one whole TLS record at a time and
the caller reports how many of its bytes the transport accepted. The identity change is additive.
`README.md`, `AGENTS.md`, and the suite's scenario identifiers are updated with the interfaces they
describe.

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
carries it. That work is not an item of this roadmap.

```json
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
      "name": "record-aligned output, sent-byte accounting, and the close outcome",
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
      "title": "Abandoned write, orderly close",
      "outcome": "`takeOutput` hands out one whole TLS record at a time and a caller reports how many of that record's bytes the transport accepted. A caller whose deadline abandons an in-flight send can then close cleanly when the transport sits at a record boundary: `shutdown` queues `close_notify` and the peer observes an orderly end. When the abandoned send left a partial record, the session reports an abrupt close and the peer observes truncation; no path reports a clean close for an alert the peer cannot parse.",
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
        "`S12-boundary`: with the peer not reading, a large write is abandoned at a record boundary, `acknowledgeOutput` reports the whole record sent, `shutdown` reports `queued`, and the peer then reads the client's `close_notify` and reports a clean end",
        "`S12-partial`: the same write is abandoned mid-record, `shutdown` reports `refused`, and the peer reports a truncated stream, which is the affirmative control that the clean-close assertion is not vacuous",
        "`S1`-`S11` and `C1`-`C8` unchanged; `examples/blocking` acknowledges each record it takes and still completes its exchange",
        "the suite's strict peer asserts `received_shutdown=1` for `S12-boundary` and `received_shutdown=0` with no alert for `S12-partial`"
      ],
      "commit": "tls: close cleanly after an abandoned write"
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
