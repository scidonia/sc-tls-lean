module

/-!
The configuration of one TLS session and the refusals a session can report.

A `Config` names the peer identity a session verifies, an optional certificate-authority file added
to the platform trust store, an optional client certificate and matching private key, the ALPN
protocols offered for the session, and whether the session offers post-handshake authentication.
Verification is not configurable: a session either completes with a verified peer or fails with the
check that refused it, which is what `Error` names. The client identity is optional as a pair:
supplying neither path keeps the session's server-only behaviour, while supplying only one is
refused as `setup`.

Post-handshake authentication is opt-in. `postHandshakeAuth` defaults to `false`, which leaves the
TLS 1.3 `post_handshake_auth` extension out of the ClientHello. When it is `true`, a TLS 1.3 peer
may send a CertificateRequest after the handshake: a session with a configured identity answers it
on the read path, and one without an identity has the peer's `certificate_required` alert reported
as `clientIdentityRequired`. TLS 1.2 has no post-handshake authentication, so the flag has no effect
there.

`Error` mirrors the constructor order in `c/openssl.c`, and that order is the tag order the bridge
uses to build its results, so the two declarations must stay in step. A session propagates a bridge
refusal unchanged: `setup` is a configuration step refused before the handshake, while `caFile` is
a certificate-authority file that exists but could not be loaded.

The ALPN offer reaches the bridge as one comma-separated string, so `Config.alpnCsv` is where that
encoding is decided. It refuses an entry that is empty or contains a comma as `setup`, because the
bridge would otherwise read such an entry as two protocols, or as no offer at all.
-/

public section

namespace Tls

/-- Why a session refused a call. The constructor order is the native tag order of `c/openssl.c`:

* `caFile`: the configured certificate-authority file could not be loaded
* `untrustedCa`: the peer's chain did not verify to a trusted anchor
* `hostnameMismatch`: the peer's certificate does not name the configured host
* `protocolVersion`: the peer does not speak the version the session requires (TLS 1.2 or later for
  `Tls.Session`, TLS 1.3 for `Tls.Handshake`)
* `truncated`: the transport ended without the peer's `close_notify`
* `record`: the TLS record layer failed
* `allocation`: native state could not be allocated
* `setup`: a configuration step before the handshake was refused
* `handshake`: the handshake failed for a reason not classified above
* `clientCertificate`: the configured client certificate file could not be loaded
* `clientKey`: the configured client private-key file could not be loaded
* `clientKeyCheck`: the configured client private key does not match the client certificate
* `clientIdentityRequired`: the peer required a client identity the session did not present -/
inductive Error where
  | caFile
  | untrustedCa
  | hostnameMismatch
  | protocolVersion
  | truncated
  | record
  | allocation
  | setup
  | handshake
  /-- The configured client certificate file could not be loaded. -/
  | clientCertificate
  /-- The configured client private-key file could not be loaded. -/
  | clientKey
  /-- The configured client private key does not match the client certificate. -/
  | clientKeyCheck
  /-- The peer required a client identity the session did not present. This constructor names only
  the TLS 1.3 `certificate_required` alert, which OpenSSL reports as reason 1116 on the read that
  observes it: the first read after the handshake completes, or the read that follows a peer's
  post-handshake certificate request. The TLS 1.2 alert has no dedicated reason: it is reported as
  `handshake`, not as this constructor. -/
  | clientIdentityRequired
  deriving BEq, Repr

/-- One session's configuration. `host` is both the name the peer's certificate must carry and the
SNI name the session sends; an IP literal is verified as an address and is sent without SNI.
`caFile` is added to the platform trust store rather than replacing it, so a private authority
extends the platform roots. The platform store is the file and directory OpenSSL resolves from
`SSL_CERT_FILE`, `SSL_CERT_DIR` and its compiled-in defaults, or, when neither trust override is in
effect (`SSL_CERT_FILE` and `SSL_CERT_DIR` are unset, or ignored for an elevated process) and the
effective trust file yields no certificate, the first common distribution bundle that yields one;
with no store and no `caFile`, creating a session is refused as `setup`. `clientCertFile`
and `clientKeyFile` are PEM paths that must be supplied together: a session presenting them
completes a peer's client-authentication request, a session supplying neither keeps the
server-only behaviour, and supplying only one is refused as `setup`. `alpn` is the offered
protocol list, in preference order, and `postHandshakeAuth` opts into TLS 1.3 post-handshake
authentication, which the default leaves out. -/
structure Config where
  /-- The peer identity the certificate is verified against. -/
  host : String
  /-- A certificate-authority file added to the platform trust store. -/
  caFile : Option String := none
  /-- A PEM client certificate the session presents, supplied together with `clientKeyFile`. -/
  clientCertFile : Option String := none
  /-- The PEM private key matching `clientCertFile`, supplied together with it. -/
  clientKeyFile : Option String := none
  /-- The ALPN protocols offered for the session, in preference order. -/
  alpn : Array String := #[]
  /-- Whether the session offers TLS 1.3 post-handshake authentication. The default `false` leaves
  the `post_handshake_auth` extension out of the ClientHello. When `true`, a TLS 1.3 peer may
  request a client certificate after the handshake: `read` answers it from
  `clientCertFile`/`clientKeyFile` when they are configured, and reports the peer's
  `certificate_required` alert as `clientIdentityRequired` when they are not. The flag has no
  effect on TLS 1.2. -/
  postHandshakeAuth : Bool := false

/-- The bridge's comma-separated ALPN offer for this configuration. An empty list configures no
extension. An empty entry, or an entry containing a comma, is refused as `setup`: the bridge reads
the string as a comma-separated list, so such an entry would otherwise become two protocols, or —
for a lone empty entry — no offer at all. -/
def Config.alpnCsv (cfg : Config) : Except Error String :=
  if cfg.alpn.any (fun entry => entry.isEmpty || entry.contains ',') then
    .error .setup
  else
    .ok (Array.foldl
      (fun csv entry => if csv.isEmpty then entry else csv ++ "," ++ entry) "" cfg.alpn)

end Tls
