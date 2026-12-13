# sc-tls

A Lean 4 package that owns one OpenSSL session bridge and a runtime-free TLS session, so that any
Lean runtime — plain blocking `IO`, a single-threaded carrier, or a thread-pool executor — can drive
a verified TLS stream over a socket it already owns. A session performs no I/O: the caller supplies
ciphertext to it and takes ciphertext out, and the socket stays with the caller. Verification is not
optional; a session either completes with a verified peer or fails with the check that refused it.
Non-goals: **no socket**, **no runtime**, and **no pump**. The library never opens, reads, or writes
a socket, imports no concurrency runtime, and contains no loop that pumps a session; each runtime's
pump belongs to that runtime.

OpenSSL 3.0.0 or later is required; the bridge refuses to compile against an older OpenSSL.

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
change for eager consumers: a host with no usable store now fails at `Session.new` instead of at the first
handshake, so callers that create sessions eagerly must handle the `.setup` refusal or supply a `caFile`. A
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

