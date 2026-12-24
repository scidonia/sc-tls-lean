import Lake
open System Lake DSL

/-!
The `sc-tls` package: one OpenSSL session bridge and runtime-free client, server, and handshake
sessions.

The sessions own no socket and call into no Lean code. The C bridge under `c/` drives an OpenSSL
session over memory BIOs, and a consumer keeps its socket and feeds ciphertext in.

The `Tls` library is the only default target, and that is deliberate. Its modules arrive with later
work, so a plain `lake build` must not need an executable's module or the bridge's C source: it
compiles the library and nothing else. The executables are built on demand. The bridge target is
declared below so later work adds only its sources; its body runs when an executable that links the
archive is built, and never for the library alone.
-/

package tls where
  version := v!"0.8.0"
  description := "An OpenSSL session bridge and a runtime-free TLS session for Lean 4."
  keywords := #["tls", "openssl", "ffi"]
  license := "Apache-2.0"
  licenseFiles := #["LICENSE", "NOTICE"]
  fixedToolchain := true

/-- The session library. Its root module is `Tls`; a module the root imports is built through it, and a
-- library module no root imports is listed here explicitly. Test modules stay out of this target. -/
@[default_target]
lean_lib Tls where
  globs := #[.one `Tls, .one `Tls.Policy]

/-- The OpenSSL bridge: `c/openssl.c` compiled and archived by Lake rather than by the dev shell, so
editing the C source rebuilds the object and relinks everything that uses it. The bridge owns no
socket and calls into no Lean code; it transfers buffers between Lean and an OpenSSL memory-BIO
session. The source arrives with the bridge work, so the body runs only when an executable that
links the archive is built. -/
extern_lib openssl pkg := do
  let srcJob ← inputFile (pkg.dir / "c" / "openssl.c") true
  let oJob ← buildO (pkg.buildDir / "c" / "openssl.o") srcJob
    #["-fPIC", s!"-I{← getLeanIncludeDir}"] #["-O2"]
  buildStaticLib (pkg.buildDir / "lib" / nameToStaticLib "openssl") #[oJob]

/-- Link arguments shared by the executables that drive a session: the OpenSSL libraries the bridge
wraps. The bridge archive itself is attached to each executable below as a Lake link object, so Lake
builds it before linking. Only these executables take the native dependency, so the library build
stays free of it. -/
def opensslLinkArgs : Array String := #["-lssl", "-lcrypto"]

/-- The conformance executable: it drives the public session against an independent peer. Its root
module `Tls.Test.Main` arrives with the conformance work, so `lake build` does not build it. -/
lean_exe «tls-contract» where
  root := `Tls.Test.Main
  moreLinkObjs := #[openssl]
  moreLinkArgs := opensslLinkArgs

/-- The server conformance executable: it drives the public server session against an independent
peer. Its root module `Tls.Test.ServerMain` arrives with the server conformance work, so `lake build`
does not build it. -/
lean_exe «tls-server-contract» where
  root := `Tls.Test.ServerMain
  moreLinkObjs := #[openssl]
  moreLinkArgs := opensslLinkArgs

/-- The reference blocking pump over plain `IO`. Its source lives under `examples/blocking/` so the
library imports nothing from it; the example arrives with the pump work. -/
lean_exe blockingPump where
  root := `BlockingPump
  srcDir := "examples/blocking"
  moreLinkObjs := #[openssl]
  moreLinkArgs := opensslLinkArgs
