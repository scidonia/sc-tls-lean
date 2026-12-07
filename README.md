# sc-tls

A Lean 4 package that owns one OpenSSL session bridge and a runtime-free TLS session, so that any
Lean runtime — plain blocking `IO`, a single-threaded carrier, or a thread-pool executor — can drive
a verified TLS stream over a socket it already owns. A session performs no I/O: the caller supplies
ciphertext to it and takes ciphertext out, and the socket stays with the caller. Verification is not
optional; a session either completes with a verified peer or fails with the check that refused it.
Non-goals: **no socket**, **no runtime**, and **no pump**. The library never opens, reads, or writes
a socket, imports no concurrency runtime, and contains no loop that pumps a session; each runtime's
pump belongs to that runtime.

## Client identity

`Tls.Config` can carry `clientCertFile` and `clientKeyFile` paths for a PEM client certificate and its matching private key. Supply both or neither; setup rejects a one-sided pair.

The bridge loads the pair and checks that the private key matches the certificate. Certificate, key, and match failures return `.clientCertificate`, `.clientKey`, and `.clientKeyCheck`, respectively. With neither path set, sessions retain the server-only behavior.

`Tls.Session.hasIdentity` reports whether the created session carries a client identity.

Against a strict TLS 1.3 peer, a valid identity completes mutual TLS and the peer observes the configured certificate subject. Without an identity, the handshake can complete before the peer's `certificate_required` alert is returned as `.clientIdentityRequired` on the first terminal `read` result after any `wantRead` or `wantWrite` results. For TLS 1.2, a missing client certificate is reported as `.handshake` because the protocol does not distinguish that failure.

Post-handshake authentication is opt-in. `Tls.Config.postHandshakeAuth` defaults to `false`, which leaves the TLS 1.3 `post_handshake_auth` extension out of the ClientHello; a peer that still calls its post-handshake request API fails on its own side before anything is sent. Set it to `true` to advertise the extension, after which a TLS 1.3 peer may request a client identity after the handshake, either before any application data or after it has received the client's request. A session with a configured identity answers the request through the read path and queues the answer as output; a session without an identity reports the peer's `certificate_required` alert as `.clientIdentityRequired` from that `read`. Because the answer is queued rather than sent, drain `takeOutput` after every `read`, including one that reports `wantRead`, before waiting for the peer. The flag has no effect on TLS 1.2, which has no post-handshake authentication.

