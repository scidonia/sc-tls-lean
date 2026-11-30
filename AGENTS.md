# Repository test decisions

## Toolchain

- Run every command that needs the toolchain through the flake, never an activated shell:
  `nix develop -c lake build`, `nix develop -c lake exe <name>`, and
  `nix develop -c bash <scenario command>`. The shell provides the official Lean release that
  `lean-toolchain` names (4.35.0), `cc`, and OpenSSL's headers and libraries. Where the flake
  cannot be built, run the same commands with the toolchain `lean-toolchain` names and say which
  of the two ran.
- `nix develop -c lake build` builds the `Tls` library, which is the default target. An
  executable is built on demand, by name (`nix develop -c lake build <exe>` or
  `nix develop -c lake exe <exe>`), and its module is compiled only then. The manifest declares
  executables whose modules and native bridge arrive with later work, so a checkout that has none
  of those sources still builds the default target.
- `lake build` is compilation evidence: the package loads and its Lean modules elaborate. It is
  not evidence that a session, a handshake, or a peer exchange behaves as claimed, and it
  exercises no OpenSSL call.

## Behavior

- Native bridge behavior is established only by executed controls run against real peers: a peer
  whose certificate the control's trust configuration accepts, a peer whose certificate it must
  refuse, and, where ALPN is configured, a peer that negotiates the protocol. A build, an import,
  or a type check cannot stand in for that evidence.
- A runtime-free session is established by running it from a carrier that imports no concurrency
  runtime (`LeanIn`, `Std.Async`, or any other) and observing a peer exchange, not by reading the
  session's imports.
- When a scenario exists, its file lives in this repository under `tests/`, and the command that
  runs it is recorded here with the scenario's ID. An executable check drives a public executable,
  names the actor and the boundary, and asserts its own outcome. It uses peers it starts itself or
  fakes; it never depends on a language model or a public network service.
