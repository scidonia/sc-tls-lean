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
  host   : String
  caFile : Option String := none
  alpn   : Array String := #[]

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
def Session.negotiatedAlpn (s : Session) : IO (Option String)
def Session.shutdown (s : Session) : IO ShutdownOutcome
def Session.free (s : Session) : IO Unit
```

`HandshakeStep` distinguishes "complete" from "wants more ciphertext in" and "has ciphertext to
send out", so a pump never blocks. Concurrency contract: a caller serialises calls into one
session; it may use one direction at a time per session, and `Policy` states when a stream ends
cleanly and when it is truncated.

## Items

| id | item | depends on | profile |
| --- | --- | --- | --- |
| T0 | Buildable package: Lake manifest, flake, license, test decisions | — | Focused |
| T1 | OpenSSL session bridge over memory BIOs, with ALPN | T0 | Assurance |
| T2 | Runtime-free `Tls.Session` over the bridge | T0, T1 | Standard |
| T3 | Pure close/eof policy: clean end, truncation, write admission | T0 | Assurance |
| T4 | Conformance suite against independent peers | T2 | Standard |
| T5 | Reference blocking pump over `Tls.Session` | T2, T3 | Focused |

## Consumer

The HTTP client (`sc-http-lean`) consumes this package in both of its runtime adapters for
`https`. That work is not an item of this roadmap; it begins after this package builds and is
tagged.

```json
{
  "version": 1,
  "amendments": [
    {
      "revision": 2,
      "source": "#proposal",
      "reason": "T0's outcome names the Lake manifest while its owned paths omitted lake-manifest.json, which the mandated lake build generates under the pinned toolchain.",
      "changes": [
        {
          "item": "T0",
          "field": "ownedPaths",
          "kind": "scope",
          "from": [
            ".gitignore",
            "AGENTS.md",
            "LICENSE",
            "NOTICE",
            "README.md",
            "flake.nix",
            "flake.lock",
            "lakefile.lean",
            "lean-toolchain",
            "Tls.lean"
          ],
          "to": [
            ".gitignore",
            "AGENTS.md",
            "LICENSE",
            "NOTICE",
            "README.md",
            "flake.nix",
            "flake.lock",
            "lakefile.lean",
            "lake-manifest.json",
            "lean-toolchain",
            "Tls.lean"
          ]
        }
      ]
    },
    {
      "revision": 3,
      "source": "#proposal",
      "reason": "Each item needs a path for its own checks: T1 and T3 had none, and T4's tests/ and fixtures/ prefixes would overlap two items independent of it. T1 gains the bridge probe root and its own subtrees, T3 a policy-check subtree, and T4 the suite subtrees plus AGENTS.md, which records the consolidated commands.",
      "changes": [
        {
          "item": "T1",
          "field": "ownedPaths",
          "kind": "ownership",
          "from": [
            "c"
          ],
          "to": [
            "c",
            "Tls/Test/Main.lean",
            "tests/bridge",
            "fixtures/bridge"
          ],
          "basis": "boundary"
        },
        {
          "item": "T3",
          "field": "ownedPaths",
          "kind": "ownership",
          "from": [
            "Tls/Policy.lean"
          ],
          "to": [
            "Tls/Policy.lean",
            "tests/policy"
          ],
          "basis": "boundary"
        },
        {
          "item": "T4",
          "field": "ownedPaths",
          "kind": "ownership",
          "from": [
            "Tls/Test",
            "tests",
            "fixtures"
          ],
          "to": [
            "Tls/Test",
            "tests/suite",
            "fixtures/suite",
            "AGENTS.md"
          ],
          "basis": "boundary"
        }
      ]
    },
    {
      "revision": 4,
      "source": "#proposal",
      "reason": "The default library target builds only the root module Tls, so a new module under Tls/ is invisible to lake build. T3 extends the library globs so the default target compiles every module; the lakefile is shared with the landed scaffold.",
      "changes": [
        {
          "item": "T3",
          "field": "ownedPaths",
          "kind": "ownership",
          "from": [
            "Tls/Policy.lean",
            "tests/policy"
          ],
          "to": [
            "Tls/Policy.lean",
            "tests/policy",
            "lakefile.lean"
          ],
          "basis": "shared-surface"
        }
      ]
    }
  ],
  "collector": "dag/tls-extraction",
  "base": "origin/main",
  "merge": "merge",
  "delivery": "pr",
  "ci": "advisory",
  "items": [
    {
      "id": "T0",
      "title": "Buildable package",
      "outcome": "A clean checkout builds with the pinned toolchain: Lake manifest, flake, license, and the repository's test decisions in AGENTS.md exist, the library target is empty, and the contract and blocking-pump executables are declared so later items add only their own sources.",
      "dependsOn": [],
      "ownedPaths": [
        ".gitignore",
        "AGENTS.md",
        "LICENSE",
        "NOTICE",
        "README.md",
        "flake.nix",
        "flake.lock",
        "lakefile.lean",
        "lake-manifest.json",
        "lean-toolchain",
        "Tls.lean"
      ],
      "profile": "Focused",
      "workflow": "build-first",
      "evidence": [
        "`nix develop -c lake build` from a clean checkout",
        "`nix flake check`",
        "the package's declared executables are listed by `lake exe` with no source yet"
      ],
      "commit": "scaffold: Lake package, flake, and test decisions"
    },
    {
      "id": "T1",
      "title": "OpenSSL session bridge",
      "outcome": "One C bridge drives an OpenSSL client session over memory BIOs with no socket and no callback into Lean, configures ALPN and reports the negotiated protocol, refuses every unverifiable peer with a distinct error, and releases every allocation on every path.",
      "dependsOn": [
        "T0"
      ],
      "ownedPaths": [
        "c",
        "Tls/Test/Main.lean",
        "tests/bridge",
        "fixtures/bridge"
      ],
      "profile": "Assurance",
      "workflow": "build-first",
      "evidence": [
        "fixture peer: a verified handshake succeeds; a self-signed peer reports the untrusted-CA refusal, which is the affirmative control that the check runs",
        "name mismatch, TLS 1.0, and an unreadable CA file each fail before the handshake and name their check",
        "ALPN: `h2` is selected when offered and reported; no overlap reports none",
        "a truncated stream is refused by read; a peer close_notify is accepted",
        "create/use/free cycle under a leak check"
      ],
      "commit": "c: OpenSSL memory-BIO session bridge with ALPN"
    },
    {
      "id": "T2",
      "title": "Runtime-free session",
      "outcome": "`Tls.Session` wraps the bridge in `IO` with `Except` outcomes: a caller drives handshake, feed, read, write, output, ALPN, and shutdown through one handle, and the built library's import closure contains no concurrency runtime.",
      "dependsOn": [
        "T0",
        "T1"
      ],
      "ownedPaths": [
        "Tls/Session.lean",
        "Tls/Config.lean",
        "Tls.lean"
      ],
      "profile": "Standard",
      "workflow": "build-first",
      "evidence": [
        "import-closure check: no `LeanIn`, no `Std.Async` in the library's transitive imports",
        "handshake, read, write, output, and shutdown exercised against the fixture peer",
        "`Session.new` with an unreadable CA file fails before the handshake"
      ],
      "commit": "tls: runtime-free session over the bridge"
    },
    {
      "id": "T3",
      "title": "Close and eof policy",
      "outcome": "A pure state machine decides what the end of a stream means: a peer close_notify produces a clean end, a transport end without one produces a truncation error, and a write is admitted only while the session is open.",
      "dependsOn": [
        "T0"
      ],
      "ownedPaths": [
        "Tls/Policy.lean",
        "tests/policy",
        "lakefile.lean"
      ],
      "profile": "Assurance",
      "workflow": "build-first",
      "evidence": [
        "executable transition checks over every event sequence up to length four",
        "kernel-checked invariants: no clean end without close_notify, no write admitted after closing begins, terminal state is absorbing"
      ],
      "commit": "tls: close and eof policy"
    },
    {
      "id": "T4",
      "title": "Conformance suite",
      "outcome": "`lake exe tls-contract` drives every TLS contract against independent local peers and exits non-zero on any mismatch; the cases are verified exchange, untrusted CA, name mismatch, ALPN selection, truncation, stall, clean close, and write ordering.",
      "dependsOn": [
        "T2"
      ],
      "ownedPaths": [
        "Tls/Test",
        "tests/suite",
        "fixtures/suite",
        "AGENTS.md"
      ],
      "profile": "Standard",
      "workflow": "build-first",
      "evidence": [
        "each mode run against an `openssl s_server` peer; the executable prints one line per mode and exits non-zero on any mismatch",
        "each refusal case is paired with a passing exchange against the same peer configuration, so the peer is shown to work before its refusal is claimed"
      ],
      "commit": "tests: TLS conformance suite and independent peers"
    },
    {
      "id": "T5",
      "title": "Reference blocking pump",
      "outcome": "`examples/blocking` performs a verified exchange over a plain `IO` socket using only `Tls.Session` and `Tls.Policy`, demonstrating that a runtime with no async monad can drive the package.",
      "dependsOn": [
        "T2",
        "T3"
      ],
      "ownedPaths": [
        "examples/blocking/"
      ],
      "profile": "Focused",
      "workflow": "build-first",
      "evidence": [
        "the example completes an exchange against the suite's peer",
        "the example's module closure contains no `Std.Async` and no `LeanIn` import"
      ],
      "commit": "examples: blocking pump over a TLS session"
    }
  ]
}
```
