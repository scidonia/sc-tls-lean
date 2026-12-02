module

public import Tls.Config
public import Tls.Session

/-!
The `Tls` root module: one OpenSSL session bridge and the runtime-free session that drives it.

Importing `Tls` brings in the whole public API: `Tls.Config` names the verified peer identity, the
optional trust anchor, and the ALPN offer, and `Tls.Session` is the handle that handshakes, feeds,
reads, writes, and shuts down. The import pulls in no concurrency runtime — no `LeanIn`, no
`Std.Async`, and no pump — so the same session runs under a single-threaded carrier, a thread-pool
executor, or plain blocking `IO`. The caller keeps its socket; the session performs no transport
I/O.
-/

public section
