module

public import Tls.Config
public import Tls.Session
public import Tls.Handshake
public import Tls.Server

/-!
The `Tls` root module: one OpenSSL session bridge and the runtime-free sessions that drive it.

Importing `Tls` brings in the whole public API: `Tls.Config` names the verified peer identity, the
optional trust anchor, and the ALPN offer; `Tls.Session` is the handle that handshakes, feeds, reads,
writes, and shuts down a TLS record stream; `Tls.Server` is its server-side peer, with a validated
shared server context and per-connection record sessions that select ALPN by server preference, verify
a required client certificate fail-closed, and report the verified subject; and `Tls.Handshake` is the
record-free TLS 1.3 handshake session that exports phase-tagged handshake message bytes, per-direction
traffic secrets, and the opaque extension 0x39 payload. The import pulls in no concurrency runtime, no
socket library, and no pump, so the same sessions run under a single-threaded carrier, a thread-pool
executor, or plain blocking `IO`. The caller keeps its transport; the sessions perform no I/O.
-/

public section
