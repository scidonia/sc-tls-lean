# Server-mode record session (`Tls.Server`)

This record fixes the public contract, error vocabulary, native bridge mapping, and independent-peer
conformance shape for the server-mode record-stream TLS session. `Tls.Server` is the server-side peer
of `Tls.Session`: one validated server `Context` is created once at listener startup and shared
read-only, and each accepted connection owns one `Session` that the caller drives with bytes it
already holds. Nothing in the library opens, reads, or writes a socket, waits on one, imports a
concurrency runtime, or calls back into Lean.

The design is TLS 1.3 only. It requires OpenSSL 3.5.0 or later, matching the existing bridge's
version floor, and the measured behavior in this record was observed on OpenSSL 3.5.8.

## 1. Scope and non-goals

`Tls.Server` provides:

- a validated, immutable server context carrying the server certificate and key, optional
  fail-closed client-certificate verification against the platform trust store plus an optional CA
  file, the server ALPN preference list, and the no-ALPN policy;
- a per-connection record-stream session over two OpenSSL memory BIOs, exposed through the shared
  `Tls.HandshakeStep`, `Tls.ReadOutcome`, `Tls.WriteOutcome`, and `Tls.ShutdownOutcome` types;
- server-preference ALPN selection, with a distinct refusal for absent or empty client ALPN under
  the `require` policy;
- typed fail-closed client-certificate refusals and the verified client subject in RFC 2253 form;
- write-half shutdown with `writeAfterShutdown`, clean `close_notify` versus abrupt truncation, and
  transparent TLS 1.3 KeyUpdate handling in the style of `Tls.Session`.

Non-goals and explicitly unchanged surfaces:

- **TLS 1.3 only.** The server context sets minimum and maximum protocol version to TLS 1.3. A
  TLS 1.2 or earlier ClientHello is refused as `.refused .protocolVersion (some 70)` and never
  negotiates an older version.
- **Runtime-free.** No socket, transport, pump loop, concurrency runtime, or Lean callback is part
  of `Tls.Server`. The caller owns the transport and moves ciphertext with `feed` and `takeOutput`.
- **No renegotiation, no resumption, no tickets, no post-handshake authentication.** Renegotiation,
  NewSessionTicket, and session resumption are suppressed in this cut; no post-handshake
  CertificateRequest is issued.
- **KeyUpdate is transparent**, exactly as for `Tls.Session`. `Tls.Server.Error` has no `keyUpdate`
  constructor, and `Tls.Handshake`'s terminal `keyUpdate` remains untouched.
- **No SNI selection or reporting.** The server ignores the SNI extension and always presents the
  single configured certificate.
- **No `abandon` in this cut.** `Session.free` is the sole and idempotent release; there is no
  abandoned-write state.
- **No shared `Session` abstraction with `Tls.Handshake`.** `Tls.Server.Session` is a distinct
  namespace and type. The role-neutral vocabulary is shared: `Tls.Error`, `Tls.HandshakeStep`,
  `Tls.ReadOutcome`, `Tls.WriteOutcome`, `Tls.ShutdownOutcome`, and the ALPN, string, certificate,
  key, and CA concepts.
- **Existing client and handshake surfaces are unchanged.** `Tls.Config` (`Tls.Error` tags 0-12),
  `Tls.Session`, `Tls.Handshake` (`Tls.Handshake.Error` tags 0-5), its single opaque extension-0x39
  slot, and its terminal `keyUpdate` semantics keep their current definitions. `Tls/Server.lean`
  imports `Tls.Session` for the shared outcome and error vocabulary and is re-exported from the
  root `Tls` module; the existing bridge entry points and enum tags are not renumbered.
- **Out of scope for this module:** certificate-status and OCSP-stapling configuration, CRL
  configuration, early data (0-RTT), custom extension handlers, per-connection configuration
  changes, multiple certificates or SNI-based selection, and reporting the negotiated cipher suite
  or protocol version (the session reports only the selected ALPN protocol and verified client
  subject). Reader-facing documentation of the server session is also outside this record.

## 2. Server context API

```lean
namespace Tls.Server

/-- How the server treats a client that offers no ALPN extension. -/
inductive AlpnPolicy where
  | allowNone   -- a client offering no ALPN extension completes with selectedAlpn = none (HTTP/1.1 fallback)
  | require     -- an ALPN protocol must be negotiated; an absent or empty ALPN extension is refused
  deriving BEq, Repr

/-- One server context's configuration. -/
structure Config where
  /-- PEM server certificate chain path. -/
  serverCertFile : String
  /-- PEM private key path matching `serverCertFile`. -/
  serverKeyFile : String
  /-- Optional client-certificate trust extension; permitted only when `requireClientCert` is true. -/
  caFile : Option String := none
  /-- Fail-closed verification of the client certificate when true. -/
  requireClientCert : Bool := false
  /-- Supported ALPN protocols in server preference order. -/
  alpn : Array String := #[]
  /-- Policy for a client that offers no ALPN extension. -/
  alpnPolicy : AlpnPolicy := .require

/-- A validated, immutable server context. -/
opaque Context : Type

def Context.new (cfg : Config) : IO (Except Error Context)
def Context.free (ctx : Context) : IO Unit
```

`Context.new` is the single validation point. Every refusal happens before any handshake byte can
exist, and no `Session` object is created by a refused context.

### Validation and refusal mapping

Configuration shape and text checks run before any native call, and the native entry repeats those
checks before allocating `SSL_CTX`; an allocation failure can therefore be reported before an
input-load refusal. The native context build then runs in this fixed order: allocate `SSL_CTX`, set
the TLS 1.3 version bounds, verify mode, and context options; load the server certificate; load the
private key and check the key/certificate match; load the trust store when client-certificate
verification is required; encode the ALPN wire preference list; allocate the alert-state index and
context wrapper; and install the info, ALPN-select, and ClientHello callbacks. A failure while
allocating any of those objects or the ALPN wire buffer is `.refused .allocation none` and can
therefore be reported before an input-load refusal; a failure setting the TLS 1.3 version bounds is
`.refused .setup none`. When more than one condition is present, the first check reached in that
order is reported.

| Condition | Refusal |
| --- | --- |
| Empty or NUL-containing `serverCertFile` or `serverKeyFile` | `.refused .setup none` |
| Empty or NUL-containing `caFile` (when supplied) | `.refused .setup none` |
| `caFile` supplied while `requireClientCert = false` | `.refused .setup none` |
| Empty, comma-containing, over-long (over 255 bytes), or NUL-containing ALPN entry | `.refused .setup none` |
| Empty `alpn` with `.require` | `.refused .setup none` |
| Server certificate file absent, unreadable, or unparseable | `.serverCertificate` |
| Server private-key file absent, unreadable, or unparseable, and not a key/certificate mismatch | `.serverKey` |
| Server private key parses but does not match the server certificate (OpenSSL key-values mismatch) | `.serverKeyCheck` |
| `requireClientCert = true`: `caFile` path names no file | `.refused .setup none` |
| `requireClientCert = true`: `caFile` exists but cannot be read or loaded | `.refused .caFile none` |
| `requireClientCert = true`: no usable platform store and no `caFile` | `.refused .setup none` |
| Any native allocation failure, including `SSL_CTX` allocation, ALPN wire encoding, trust-directory probing, alert-state index, and context wrapper | `.refused .allocation none` |

ALPN entries follow the same text rule as `Tls.Config.alpnCsv`: each entry is nonempty and contains
neither a comma nor a NUL. Because the wire form carries a one-byte protocol length, an entry
longer than 255 bytes is likewise refused `.refused .setup none`. An empty `alpn` list is valid
only with `.allowNone`; with `.require` it is `.refused .setup none` before any native context is
allocated.

### Trust-store policy

Platform trust roots are loaded and probed **only** when `requireClientCert = true`. When
`requireClientCert = false`, no platform trust-store probe runs and a supplied `caFile` is refused
as `.refused .setup none`; a non-mTLS server therefore starts on a host with no usable trust store,
and a supplied CA path can never be silently unused.

When `requireClientCert = true`, the trust policy is the same as `Tls.Session`:

- trust anchors are the platform store plus `caFile` when supplied, so a private CA extends the
  platform roots rather than replacing them;
- a loadable `caFile` is sufficient even when the platform store yields no certificate;
- a `caFile` path where no file exists is `.refused .setup none`; a file that exists but cannot be
  read or loaded is `.refused .caFile none`;
- a host with no usable store and no `caFile` is `.refused .setup none`;
- an allocation failure while probing trust directories is `.refused .allocation none`.

The platform store resolution (environment variables, compiled-in locations, distribution-bundle
fallback, and the elevated-privilege rule) is exactly the policy already documented for the
platform trust store in the package documentation.

### Context lifetime, immutability, and sharing

A `Context` is immutable after `Context.new` returns and is loaded once at listener startup. Its
configuration is never mutated by a session, and no per-connection state is stored on the context
itself.

Sharing rule:

- One `Context` may be used concurrently from multiple worker lanes or threads for `Session.new`;
  each call only runs `SSL_new` against the shared `SSL_CTX` and owns an independent `SSL` object.
  Sessions never share an `SSL` object.
- The native context is refcounted atomically. The `Context` handle holds one reference, and each
  `Session` acquires its own reference in `Session.new` and releases it in `Session.free`. Existing
  sessions remain usable after `Context.free`, because they keep their own `SSL_CTX` reference
  until freed.
- `Context.free` is idempotent, releases the caller's reference once, and leaves any live sessions
  intact; the last release disposes the `SSL_CTX`. Calling `Context.free` a second time does
  nothing.
- `Session.new` on a freed context throws an `IO.Error` whose message names
  `Tls.Server.Session.new` and the release (the canonical naming rule of §3); it never reaches the
  released native handle.
- The caller serialises the lifecycle: `Context.free` must not run concurrently with `Session.new`
  on the same context. Concurrent `Session.new` calls alone are permitted.

Measured context reuse on OpenSSL 3.5.8 confirmed that one `SSL_CTX` served sequential and
interleaved `SSL` objects, remained usable after `SSL_free` of every object, and remained usable
after one of two interleaved sessions was freed. Those probes stayed on one thread; the independent
socket/peer measurement of concurrent sharing is server conformance case `V14-concurrent` (§9).
There, one immutable `Context` served a sequential seed-0 control session and then four dedicated OS
threads calling `Session.new` concurrently: each session completed a TLS 1.3 handshake, negotiated
`h2`, exchanged its own distinct 4096-byte payload byte-for-byte against its own independent OpenSSL
client process, and closed cleanly; observed OS-thread identities were distinct from the main
thread and from each other, and valgrind reported zero definite and indirect leaks. `Context.free`
remains serialized against `Session.new`, and a `Session` is still used by one caller at a time.
The measurement makes no claim about arbitrary thread counts, performance, or lock freedom.

## 3. Per-connection session API

```lean
namespace Tls.Server

/-- One per-connection server record session. -/
opaque Session : Type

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

The outcome types are the existing `Tls.HandshakeStep` (`complete`, `wantInput`, `wantOutput`),
`Tls.ReadOutcome` (`data`, `eof`, `wantRead`, `wantWrite`), `Tls.WriteOutcome` (`written count`,
`wantRead`, `wantWrite`), and `Tls.ShutdownOutcome` (`queued`, `wantRead`, `wantWrite`, `refused`).
No duplicate outcome types are introduced.

### Creation

`Session.new` is cheap. It allocates an `SSL` object over two memory BIOs from the context with
`SSL_new` and sets the accept state. It produces no handshake byte, queues no output, and performs
no I/O. Its only failures are an allocation refusal, returned as `.error (.refused .allocation none)`,
or a freed-context `IO.Error` naming `Tls.Server.Session.new` and the release. A refused context
never yielded a `Context` value, so no session can be created from one.

### Driving rules

The driving rules mirror `Tls.Session`:

- The caller loops on `handshake`, `read`, and `write`. After **every** call, including
  `handshake` returning `.complete` and `shutdown` returning `queued`, the caller calls
  `takeOutput` repeatedly until it returns an empty `ByteArray` and sends what it took.
- Every received byte is passed to `feed` before the next protocol call.
- A fresh server session over empty memory BIOs produces no output: `handshake` returns
  `.wantInput` with no queued bytes (OpenSSL's `SSL_do_handshake` returns -1 with
  `SSL_ERROR_WANT_READ` and zero pending output). The caller feeds the client's `ClientHello`,
  calls `handshake`, drains and sends the server's queued flight (which appears after ClientHello
  processing), and continues feeding and driving. `handshake` returns `.complete` only after
  OpenSSL accepted the server handshake, the configured ALPN policy passed, and any required
  client-certificate verification passed. The caller still drains the final flight after
  `.complete`. A subsequent `handshake` call on a completed session reports `.complete` without
  producing bytes.
- A session with incomplete input or output reports `.wantInput` / `.wantOutput` from `handshake`,
  and `wantRead` / `wantWrite` from `read`/`write`; none of these are errors.
- `inputEof` must be called once after the last received byte so `read` can distinguish the peer's
  `close_notify` (`.ok .eof`) from a transport that ended without one (typed truncation). It is
  idempotent and cannot fail; on a freed session it throws the `IO.Error` naming
  `Tls.Server.inputEof` and the release.
- `read` accepts a `max` of plaintext bytes; `max` is clamped to 1 MiB (`1024 * 1024`) before the
  native call, and `max = 0` reports `wantRead` without consuming input. A read may return fewer
  bytes than requested; the remaining plaintext stays buffered for the next read.
- `write` encrypts `plaintext` from `offset`. A short `written count` is normal: the caller advances
  `offset` by `count` and retries with the same array, which is not copied. An offset at the end of
  the array reports `written 0`. Partial-write mode is enabled on the context, so one call accepts
  at most one TLS record's worth of plaintext.
- Typed refusals from `read` and `write` are `.refused .record alert` for a record-layer failure,
  `.refused .allocation none` for allocation failure, and the handshake/ALPN/certificate refusals of
  §§4-5; a stream ended without `close_notify` is `.refused .truncated alert` (see §6). The `alert`
  field everywhere in `Tls.Server.Error` is the TLS alert code associated with the refusal: the
  last outbound alert this session attempted to send (captured by the info callback), or — when the
  session sent none and the refusal was caused by a peer-stated fatal alert — the peer's fatal
  alert description. Outbound takes precedence; when neither exists the field is `none`.

### Owner-lane and handover rules

- A `Session` is driven by one caller at a time and may drive one direction at a time. It carries
  no runtime thread or lane binding and retains no socket, file descriptor, or transport object. The
  transaction and connection state stay with the caller.
- A session may move to a different worker lane only by exclusive handoff: all calls made by the
  previous owner must have returned and no concurrent call may overlap on the same session. The
  handoff needs no runtime cooperation from `Tls.Server`, which is what lets a connection and its
  `Session` travel together across an HTTP/1.1 upgrade handover without exposing or retaining raw
  transport.
- `free` is the sole and idempotent release. It may be called after a refusal, a completed
  handshake, or a clean or abrupt close. A second `free` does nothing.
- Post-release errors use one canonical naming form: a session operation on a freed session
  throws an `IO.Error` whose message names `Tls.Server.<operation>` and the release, using the
  exact Lean operation name — `handshake`, `feed`, `inputEof`, `read`, `write`, `takeOutput`,
  `shutdown`, `selectedAlpn`, `failure?`, `peerSubject?`, or `free`. `free` itself is idempotent,
  so a second `free` does nothing rather than throwing; every other session operation throws that
  error. Constructing a session from a freed context names `Tls.Server.Session.new` and the
  release. The native pointers remain behind a private closure/cell and are never reachable from
  the public `Session` value.
- No operation is thread-safe on one session. `failure?` and the accessors are covered by the same
  one-caller rule.

### Accessors and failure peek

`selectedAlpn`:

- returns `some protocol` only for a completed handshake whose selected protocol is valid UTF-8 and
  equals one configured entry of `Config.alpn`;
- returns `none` before completion, after a refused handshake, when `.allowNone` accepted a client
  that offered no ALPN extension, or when no protocol was selected;
- throws the post-free `IO.Error` naming `Tls.Server.selectedAlpn` and the release.

`peerSubject?`:

- returns `some subject` after a completed handshake that verified a client certificate, rendered as
  RFC 2253 UTF-8 via `X509_NAME_print_ex(..., XN_FLAG_RFC2253, NULL)` from the verified
  certificate;
- returns `none` before completion, without `requireClientCert`, or when no certificate was
  verified (including any refused handshake);
- never exposes an unverified certificate or subject;
- throws the post-free `IO.Error` naming `Tls.Server.peerSubject?` and the release.

`failure?` mirrors `Tls.Session.failure?`:

- it is a non-consuming peek at the input already handed to `feed`;
- it returns `some error` only for a fatal alert the peer stated, carrying the typed refusal the
  following `read` replays; for a peer fatal alert after completion that is
  `.refused .record (some peerAlert)`;
- it returns `none` for buffered plaintext (which remains readable), an idle session, an orderly
  peer close, or a non-alert terminal break (such as an abrupt transport end or a malformed record);
- the following `read` reports the same typed refusal stored by the peek, and `failure?` itself
  computes the alert classification once;
- an incoming TLS 1.3 KeyUpdate is not an error and never produces a `failure?` result;
- the `abandon` semantics of `Tls.Session` do not apply because there is no `abandon` in this cut;
- on a freed session it throws an `IO.Error` naming `Tls.Server.failure?` and the release.

## 4. ALPN selection and no-ALPN policy

Selection is server-side only and uses server preference:

- The server selects the first entry of `Config.alpn` (in configured preference order) that the
  client offered. Client ordering does not influence preference.
- The selected byte string must equal one complete configured entry and be valid UTF-8; only then
  is it reported by `selectedAlpn`.

Refusals:

- **Client offered a nonempty ALPN list with no overlap** with `Config.alpn`: the ALPN select
  callback returns `SSL_TLSEXT_ERR_ALERT_FATAL`. The handshake is refused before ServerHello as
  `.noCommonAlpn (some 120)` (alert 120 `no_application_protocol`, OpenSSL ERR reason 235). No
  completion is reported and no application data is accepted.
- **Client offered no ALPN extension**:
  - `.allowNone` completes the handshake with `selectedAlpn = none`, as the HTTP/1.1 fallback; the
    select callback is not called;
  - `.require` refuses before ServerHello as `.noCommonAlpn (some 120)`. This is implemented in
    `SSL_CTX_set_client_hello_cb` using
    `SSL_client_hello_get0_ext(TLSEXT_TYPE_application_layer_protocol_negotiation)`: an absent
    extension makes the callback return `SSL_CLIENT_HELLO_ERROR` with
    `*al = SSL_AD_NO_APPLICATION_PROTOCOL` (120). The measured outbound bytes are the seven-byte
    plaintext alert record `15030300020278`, emitted before ServerHello, with ERR reason 234
    (`callback failed`).

This refusal must happen during ClientHello processing, not as a post-handshake check, because the
server flight has already been emitted by the time a post-handshake check can run. It is distinct
from an ordinary `.refused .handshake`: the dedicated `noCommonAlpn` constructor identifies the
ALPN cause.

- **Client offered a present-but-empty ALPN extension** (zero-length extension data, or an empty
  `ProtocolNameList` encoded as `00 00`):
  - `.require` treats absent, zero-length (`outlen == 0`), and empty-list (`outlen == 2` with bytes
    `00 00`) encodings alike as missing in `SSL_CTX_set_client_hello_cb`, and refuses before
    ServerHello as `.noCommonAlpn (some 120)` with the same plaintext `15030300020278` record and
    ERR reason 234;
  - `.allowNone` returns success from the ClientHello callback, after which OpenSSL's ALPN
    extension decoder rejects the malformed encoding before `alpn_select_cb` runs. The refusal is
    `.refused .handshake (some 50)` (alert 50 `decode_error`, ERR reason 110 `bad extension`), not a
    completion with `selectedAlpn = none`. The select callback's accept versus fatal-alert choice is
    never reached for this encoding.

No ordinary OpenSSL client emits an empty ALPN extension: `SSL_CTX_set_alpn_protos` rejects a
zero-length entry, so the present-but-empty rows are exercised with raw ClientHello probes
(measured); an absent ALPN extension is exercised by an ordinary client that simply omits ALPN.

- **Client offered a malformed nonempty ALPN list** (for example a declared length of one with a
  zero-length protocol, `00 01 00`): it is not treated as "empty" under either policy. OpenSSL's
  own extension decoding fails before the select callback and reports `.refused .handshake
  (some 50)` (measured: alert 50 `decode_error`, ERR reason 110 `bad extension`).

Empty `Config.alpn`:

- with `.require`, `Context.new` refuses `.refused .setup none` before any native context;
- with `.allowNone`, the context is valid and still installs the ALPN select callback: a client
  offering any protocol has no overlap and is refused `.noCommonAlpn (some 120)`, while a client
  offering no ALPN extension completes with `selectedAlpn = none`. A present-but-empty or malformed
  ALPN extension is rejected by OpenSSL's decoder before the select callback with alert 50, as
  above.

ALPN entries are validated in `Context.new` exactly as described in §2. The ALPN wire preference
list is retained by the context for the life of the context; the session never re-parses the CSV
and never mutates preference. The `alpnPolicy` native tag order is `allowNone = 0`, `require = 1`.

## 5. Client-certificate verification and verified peer identity

Both modes are decided at `Context.new` and fixed on the `SSL_CTX`:

- `requireClientCert = false`: OpenSSL verify mode is `SSL_VERIFY_NONE`. No CertificateRequest is
  sent, no client-certificate verification is performed, no platform trust-store probe runs, a
  supplied `caFile` is refused `.refused .setup none`, and `peerSubject?` is `none` for every
  session.
- `requireClientCert = true`: OpenSSL verify mode is
  `SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT`, which is fail-closed. Trust anchors are the
  platform store plus optional `caFile` per §2. There is no hostname or IP identity check for the
  client certificate, and no post-handshake authentication is issued.

### Refusal classification

When the handshake refuses the client certificate, classification uses the measured OpenSSL verify
result and error reason, with missing-certificate detection independent of `verify_result`:

| Client certificate condition | Server refusal | Measured OpenSSL observation |
| --- | --- | --- |
| Required certificate absent | `.peerCertificateRequired alert` | alert 116 `certificate_required`; ERR reason 199 `peer did not return a certificate`; `verify_result = 0` |
| Certificate expired | `.peerCertificateExpired alert` | `verify_result = 10` (certificate has expired); alert 45 `certificate_expired` |
| Certificate not yet valid | `.peerCertificateExpired alert` | `verify_result = 9` (certificate is not yet valid); alert 42 `bad_certificate` |
| Chain does not verify to a trusted anchor (untrusted, self-signed) | `.peerCertificateUntrusted alert` | `verify_result` 18/19/20/21/24/27/28 (for example self-signed 18, unable to get local issuer 20); alert 48 `unknown_ca` |
| Malformed or unparseable certificate, signature failure, unsupported critical extension, or any other non-OK verification | `.peerCertificateInvalid alert` | tampered signature `verify_result = 7` (certificate signature failure), alert 51 `decrypt_error`; SSL ERR reason 134 `certificate verify failed` after non-SSL entries in the error queue |

Rules derived from this table:

- **Missing certificate is detected from certificate absence / ERR reason 199, never from
  `verify_result != OK`.** Measured `verify_result` is `0` (`ok`) in the missing case, so a check
  that only inspects `verify_result` would let the handshake pass or misclassify the refusal. The
  bridge checks whether a peer certificate was actually presented and scans the drained error queue
  for reason 199.
- **The whole OpenSSL ERR queue is drained for classification.** Non-SSL errors can precede the SSL
  reason: the measured tampered-signature refusal had entries from the EVP provider (reason 234),
  the ASN.1 routines (reason 524294), and only then the SSL certificate-verify-failure entry
  (reason 134). Classification must not read only the first entry and must clear the remaining
  queue after draining.
- **Expired and not-yet-valid map to the same refusal constructor** with different alert codes
  (45 and 42 respectively).
- **Untrusted set** is verify result 18, 19, 20, 21, 24, 27, 28. Any other non-OK verify result
  (for example 7) or a certificate parse failure while a certificate was presented is
  `peerCertificateInvalid`.
- **The carried alert is the associated alert defined in §3**: the last outbound alert this
  session attempted to send captured by the info callback, or, when the session sent none and the
  refusal was caused by a peer-stated fatal alert, the peer's fatal alert description; `none` when
  neither exists. `Error.alert?` exposes it (§7).

The verified subject is extracted only after the handshake has completed successfully and the
certificate has been verified. `SSL_get1_peer_certificate` returns the verified client certificate
presented by the peer (released with `X509_free` after extraction); its subject is rendered with
`X509_NAME_print_ex(..., XN_FLAG_RFC2253, NULL)`. For example, a certificate with `CN=client` and
`O=Trusted` renders as `O=Trusted,CN=client` (RFC 2253 order), not OpenSSL's one-line
`/CN=client/O=Trusted`. No unverified certificate or subject is ever exposed. Before completion,
without `requireClientCert`, or when no certificate was verified, `peerSubject?` returns `none`.

## 6. Write-half shutdown, close, and truncation

`Session.shutdown` mirrors `Tls.Session.ShutdownOutcome`:

- `queued` means this side's `close_notify` was queued and is in `takeOutput` (a nonnegative
  `SSL_shutdown` result, 0 or 1); the caller drains and sends it;
- `wantRead` / `wantWrite` mean no alert was queued by this call and the same call may be retried
  after that direction moves;
- `refused` means no `close_notify` was produced (for example before the handshake completed, or
  while OpenSSL is in the middle of another operation), so the caller records an abrupt close.

The first `shutdown` call closes the write half regardless of its returned outcome. All later
`write` calls return `.error .writeAfterShutdown`, including a call with `offset >= length` (where a
normal write would report `written 0`). `takeOutput`, `feed`, `read`, and repeated/retried
`shutdown` calls continue to work; reads continue after `queued` until the peer's `close_notify`
yields `.ok .eof`.

Measured OpenSSL 3.5.8 behavior this API sits on:

- The first `SSL_shutdown` returns 0, sets `SENT`, and queues `close_notify` as a 24-byte TLS 1.3
  record (`0x17` record of length 19). A second `SSL_shutdown` before the peer's `close_notify`
  returns `-1` with `SSL_ERROR_WANT_READ` and queues nothing.
- Reads continue after local shutdown: application data already produced by the peer remains
  readable (`SSL_read` returned the buffered 10 bytes after `SENT`).
- A peer `close_notify` yields `SSL_read` 0 with `SSL_ERROR_ZERO_RETURN` and `RECEIVED_SHUTDOWN`
  set in `SSL_get_shutdown`. A second `SSL_shutdown` after receiving it returns 1 and sets
  `SENT|RECEIVED`.
- An abrupt transport end yields `SSL_read` 0 with `SSL_ERROR_SSL` and ERR reason 294
  (`unexpected_eof`, `0A000126`) and no `RECEIVED_SHUTDOWN`; `SSL_get_shutdown` stays 0 (or `SENT`
  if local shutdown was already queued). Return value 0 alone is insufficient: clean and abrupt
  endings both return 0, and only the `ZERO_RETURN` + `RECEIVED_SHUTDOWN` versus
  `SSL_ERROR_SSL` + ERR 294 distinction separates them.
- `SSL_write` after local `SENT_SHUTDOWN` fails with `SSL_ERROR_SSL` and ERR reason 207
  (`protocol is shutdown`, `0A0000CF`). OpenSSL itself permits writes after receiving the peer's
  `close_notify` until local shutdown is performed (measured `SSL_write` returned 1 after peer
  `close_notify` and before local `shutdown`). An abrupt EOF in an open session can queue a
  24-byte fatal alert record, and after local shutdown a queued alert may still be pending; output
  must remain drainable with `takeOutput` and be sent by the caller.

API consequences:

- A clean close is reported only when the peer's `close_notify` arrived and `read` returns
  `.ok .eof`. If `inputEof` reported transport end and no `close_notify` arrived, `read` returns
  `.error (.refused .truncated alert)` and never `.ok .eof`; the caller must record a truncated
  stream. The `alert` field is the associated alert defined in §3; the measured abrupt-EOF case
  can queue a 24-byte alert record, which the caller still drains.
- Writes after receiving the peer `close_notify` are allowed until the caller invokes `shutdown`;
  once the first `shutdown` call occurs, the write half is closed and `.writeAfterShutdown` is
  returned.
- `failure?` returns `some (.refused .record (some peerAlert))` for a peer fatal alert captured by
  the info callback (TLS 1.3 post-handshake alerts are encrypted and not visible in the raw BIO);
  the associated alert is the peer's fatal alert description when no outbound alert was sent, and
  the following `read` replays that same typed refusal. It returns `none` for buffered plaintext,
  an idle session, orderly close, or a non-alert terminal break.

### KeyUpdate

Incoming TLS 1.3 KeyUpdate is transparent, as in `Tls.Session`:

- OpenSSL 3.5.8's record layer consumes a KeyUpdate during `SSL_read`. `SSL_read` returns data if
  application data was also buffered, or `-1` with `SSL_ERROR_WANT_READ` when only the KeyUpdate
  arrived; there is no `SSL_ERROR_WANT_KEY_UPDATE` and no `SSL_R_KEY_UPDATE`, and the ERR queue is
  empty.
- An update-requested peer message is answered only before the next server `SSL_write`; neither
  `read` nor `shutdown` flushes the answer. The answer is queued together with that next write
  (measured: after a requested KeyUpdate read returned `WANT_READ` with zero pending output, the
  next `SSL_write` queued 61 bytes including the KeyUpdate record; a subsequent `SSL_shutdown`
  after a requested KeyUpdate queued only the 24-byte `close_notify`). Callers drain `takeOutput`
  after writes as usual.
- `SSL_do_handshake` does not process a post-handshake KeyUpdate; the pending bytes remain in the
  read BIO until `SSL_read` runs.

There is no `keyUpdate` constructor in `Tls.Server.Error`, no KeyUpdate error outcome from `read`,
and `Tls.Handshake`'s terminal `keyUpdate` refusal is unchanged.

## 7. Error vocabulary and native tag order

Define `Tls.Server.Error` in `namespace Tls.Server`; keep `Tls.Error` (tags 0-12 in
`Tls/Config.lean` and `c/openssl.c`) and `Tls.Handshake.Error` (tags 0-5) unchanged. The native
enum in `c/openssl.c` must mirror this table exactly.

| tag | constructor | meaning / carried fields |
| --- | --- | --- |
| 0 | `refused (error : Tls.Error) (alert : Option UInt8)` | shared cause (`setup`, `caFile`, `protocolVersion`, `truncated`, `record`, `allocation`, `handshake`, ...) plus associated alert (§3) |
| 1 | `serverCertificate` | server certificate file could not be loaded |
| 2 | `serverKey` | server private-key file could not be loaded |
| 3 | `serverKeyCheck` | server private key does not match the server certificate |
| 4 | `noCommonAlpn (alert : Option UInt8)` | no ALPN protocol acceptable (no overlap, or none offered under `require`); alert 120 when OpenSSL sent it |
| 5 | `peerCertificateRequired (alert : Option UInt8)` | required client certificate absent (fail-closed) |
| 6 | `peerCertificateUntrusted (alert : Option UInt8)` | client chain did not verify to a trusted anchor |
| 7 | `peerCertificateInvalid (alert : Option UInt8)` | client certificate malformed or otherwise invalid |
| 8 | `peerCertificateExpired (alert : Option UInt8)` | client certificate expired or not yet valid |
| 9 | `writeAfterShutdown` | write attempted after write-half shutdown began |

```lean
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
  deriving BEq, Repr

def Error.alert? : Error → Option UInt8
  | .refused _ alert => alert
  | .noCommonAlpn alert => alert
  | .peerCertificateRequired alert => alert
  | .peerCertificateUntrusted alert => alert
  | .peerCertificateInvalid alert => alert
  | .peerCertificateExpired alert => alert
  | .serverCertificate | .serverKey | .serverKeyCheck | .writeAfterShutdown => none
```

`Error.alert?` returns the carried alert for tags 0, 4, 5, 6, 7, and 8, and `none` for tags 1, 2,
3, and 9. Every alert-carrying constructor carries the associated alert defined in §3: outbound
alert if the session attempted to send one, otherwise the peer's fatal alert description when the
refusal was caused by a peer-stated fatal alert, otherwise `none`. `AlpnPolicy` native tag order is
`allowNone = 0`, `require = 1`.

Server-specific refusals live in `Tls.Server.Error`, not appended to `Tls.Error`, so existing
exhaustive matches over `Tls.Error` and the record-free handshake contract stay stable. Server
identity load and key-check failures use the dedicated nullary constructors above rather than the
client-scoped `Tls.Error.clientCertificate` / `clientKey` / `clientKeyCheck` constructors; those
remain the client identity constructors.

## 8. C bridge mapping

The following is the native bridge contract in `c/openssl.c`; the existing client and handshake
entry points and enum tags must not be renumbered or changed.

### Context entry points

- `sctls_srv_ctx_new(serverCertFile, serverKeyFile, caFile, requireClientCert, alpnCsv, alpnPolicy)`
  returns the typed `IO` result carrying a context handle.
- `sctls_srv_ctx_free(handle)` releases the caller's context reference and returns `IO Unit`.

Native configuration performed in `sctls_srv_ctx_new`:

- allocate `SSL_CTX` with `TLS_server_method()`;
- set both minimum and maximum protocol version to `TLS1_3_VERSION` (`SSL_CTX_set_min_proto_version`
  and `SSL_CTX_set_max_proto_version`);
- set the verify mode from `requireClientCert`: `SSL_VERIFY_NONE` when false,
  `SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT` when true; no hostname/IP verify parameter is
  set;
- load the server certificate chain with `SSL_CTX_use_certificate_chain_file` and the private key
  with `SSL_CTX_use_PrivateKey_file(..., SSL_FILETYPE_PEM)`, then check with
  `SSL_CTX_check_private_key`. A failure of certificate load is `serverCertificate`; a key load
  failure is `serverKey`, except a key/certificate mismatch (measured at `use_PrivateKey_file` as
  `X509_R_KEY_VALUES_MISMATCH`) is `serverKeyCheck`; a failed `check_private_key` is
  `serverKeyCheck`;
- trust-store loading reuses the `sctls_load_platform_roots` / `sctls_load_credentials` policy
  **only** when `requireClientCert = true`: platform roots plus optional `caFile`, with the
  `.refused .setup`, `.refused .caFile`, and `.refused .allocation` classifications of §2. When
  `requireClientCert = false`, do not call the platform-root probe, and refuse a supplied `caFile`
  as `.refused .setup none`;
- install `SSL_CTX_set_alpn_select_cb` with the server preference list retained (selection scans
  the server list first and returns `SSL_TLSEXT_ERR_ALERT_FATAL` when no client protocol matches);
  install it even when `alpn` is empty and `alpnPolicy` is `.allowNone`, so any offered protocol is
  refused with alert 120;
- install `SSL_CTX_set_client_hello_cb`: under `.require`, call
  `SSL_client_hello_get0_ext(client_hello, TLSEXT_TYPE_application_layer_protocol_negotiation, &data, &len)`
  and return `SSL_CLIENT_HELLO_ERROR` with `*al = SSL_AD_NO_APPLICATION_PROTOCOL` when the extension
  is absent (`return == 0`), zero-length (`len == 0`), or an empty protocol list (`len == 2` with
  bytes `00 00`); otherwise return `SSL_CLIENT_HELLO_SUCCESS`. Under `.allowNone`, the callback
  returns success without refusing. An absent ALPN extension then leaves the select callback
  uncalled and completes with no selection, while a present-but-empty or malformed ALPN extension
  is rejected by OpenSSL's extension decoder before the select callback with alert 50
  (`decode_error`) and ERR reason 110 (`bad extension`);
- set `SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_TICKET` with `SSL_CTX_set_options`, set
  `SSL_CTX_set_num_tickets(ctx, 0)`, and set `SSL_SESS_CACHE_OFF` with
  `SSL_CTX_set_session_cache_mode`;
- set `SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER` with
  `SSL_CTX_set_mode`;
- clean up every partial allocation and every refusal path before returning; never leave a partially
  configured context reachable.

One process-global `SSL_get_ex_new_index` slot is created once for per-`SSL` alert state.
`SSL_CTX_set_info_callback` is installed on the server context and records
`SSL_CB_ALERT | SSL_CB_WRITE` and `SSL_CB_ALERT | SSL_CB_READ` events, taking the alert description
from the low byte of `ret` and the direction from the callback's `where` value. The per-`SSL` state
box, attached with `SSL_set_ex_data` in `sctls_srv_new` and freed after `SSL_free`, records the
last outbound alert description with a seen flag and the last inbound fatal alert description with
a seen flag. Classification chooses the outbound alert if captured; otherwise, when the refusal was
caused by a peer-stated fatal alert, it chooses the inbound peer alert; otherwise the associated
alert is `none`. `failure?` uses the inbound peer alert and stores the classification so the
following read replays it. The info callback must resolve state through `SSL_get_ex_data` on the
`SSL *` argument, never through a context-global variable, so multiple SSL objects sharing one
context are isolated. TLS 1.3 post-handshake alerts are encrypted and are not visible in the raw
BIO; the info callback is the capture path. Drain the whole OpenSSL ERR queue when classifying a
failure, since non-SSL entries can precede the SSL reason.

### Session entry points

- `sctls_srv_new(ctxHandle)` returns `IO (Except Error SessionHandle)`; allocates an `SSL` with
  `SSL_new` over two `BIO_s_mem()` BIOs (owned by the `SSL`), sets
  `BIO_set_mem_eof_return(read_bio, -1)`, calls `SSL_set_bio`, `SSL_set_accept_state`, and attaches
  the per-SSL alert state. It produces no handshake bytes, no output, and performs no I/O. It
  acquires its own reference to the context wrapper. Any allocation failure is
  `.refused .allocation none`.
- `sctls_srv_handshake(handle)` returns `IO (Except Error HandshakeStep)`.
- `sctls_srv_feed(handle, ciphertext)` returns `IO (Except Error Unit)`.
- `sctls_srv_input_eof(handle)` returns `IO Unit`; signals transport end by setting the read BIO's
  eof return to `0` (or an equivalent EOF marker), so an empty read BIO no longer reports
  `WANT_READ`.
- `sctls_srv_take_output(handle)` returns `IO ByteArray`; drains pending ciphertext from the write
  BIO. The caller drains repeatedly until empty after every call, including handshake success and
  shutdown.
- `sctls_srv_read(handle, max)` returns `IO (Except Error ReadOutcome)`; clamps the request to
  `SCTLS_IO_LIMIT` (1 MiB), returns `data`/`wantRead`/`eof`, and classifies truncation as in §6.
- `sctls_srv_write(handle, plaintext, offset)` returns `IO (Except Error WriteOutcome)`; clamps a
  single attempt to `SCTLS_IO_LIMIT`, reports partial `written count` per record, and returns
  `writeAfterShutdown` after the write half is closed (also mapping OpenSSL ERR reason 207
  `protocol is shutdown` to the same error).
- `sctls_srv_shutdown(handle)` returns `IO ShutdownOutcome`; maps a nonnegative `SSL_shutdown`
  result (0 or 1) to `queued`, `SSL_ERROR_WANT_READ` to `wantRead`, `SSL_ERROR_WANT_WRITE` to
  `wantWrite`, and any other failure to `refused`.
- `sctls_srv_selected_alpn(handle)` returns `IO (Option String)`; reports only a selection accepted
  by the retained-preference predicate (valid UTF-8 and equal to one configured entry), `none`
  before completion or when nothing was selected.
- `sctls_srv_peer_subject(handle)` returns `IO (Option String)`; only after verified completion,
  use `SSL_get1_peer_certificate` and `X509_NAME_print_ex(..., XN_FLAG_RFC2253, NULL)`, free the
  certificate with `X509_free`, and return `none` otherwise.
- `sctls_srv_failure(handle)` returns `IO (Option Error)`; non-consuming peek at the buffered
  input's fatal peer alert, using the inbound peer alert as the associated alert and storing the
  classification so the next read replays it.
- `sctls_srv_free(handle)` returns `IO Unit`; releases the `SSL` (and its two BIOs), the per-SSL
  alert state, and the session's context reference; the Lean wrapper makes repeated `free`
  idempotent so the bridge is called once.

Native behavior constraints:

- Memory-BIO mode uses two memory BIOs with `BIO_set_mem_eof_return(read_bio, -1)` until
  `inputEof`. With memory BIOs, OpenSSL does not report `SSL_ERROR_WANT_WRITE`; output always
  accumulates in the write BIO and is drained with `sctls_srv_take_output`. A pump loop must still
  drain after every call, including the call that reports handshake completion and each shutdown
  call.
- Partial write returns per-record counts. A 40,000-byte write with partial-write mode measured
  16,384 + 16,384 + 7,232 accepted bytes across three calls, with write-BIO chunks of 16,406,
  16,406, and 7,254 bytes; the caller resumes at `offset + count` with the same buffer.
- Reads chunk by requested size and available plaintext: a 5,000-byte write was read as 1,000 then
  4,000 bytes, and a 40,000-byte payload was read in chunks of 100, 1,000, 15,284, 16,384, and
  7,232 bytes. `SSL_pending` holds the remainder; no read is required to fill `max`.
- EOF classification must inspect `SSL_get_error` and the drained ERR queue, not the return value
  alone: `SSL_read` returning 0 with `SSL_ERROR_ZERO_RETURN` and `RECEIVED_SHUTDOWN` is clean
  `close_notify`, while `SSL_read` returning 0 with `SSL_ERROR_SSL` and ERR reason 294
  (`unexpected_eof`) and no `RECEIVED_SHUTDOWN` is truncation (also for a partial record or after a
  complete record has been delivered). A transport end without `inputEof` leaves the empty read
  BIO reporting `WANT_READ`.
- Missing-client-certificate detection checks certificate absence / ERR reason 199 and must not
  depend on `verify_result != 0`, because the missing case reported `verify_result = 0`. Verify
  result 10 or 9 is expired; 18/19/20/21/24/27/28 is untrusted; other non-OK verification (for
  example 7) or a parse failure while a certificate was presented is invalid. All classifications
  drain the entire ERR queue.
- `SSL_write` after local shutdown must return `writeAfterShutdown`. OpenSSL's own ERR reason 207 is
  detected in the bridge and mapped to the same error; the Lean layer also refuses writes after the
  first `shutdown` call without calling the bridge.
- `SSL_get1_peer_certificate` and RFC 2253 subject extraction are only available after a verified
  completion; `peerSubject?` never reads an unverified certificate.
- Context reuse: each `SSL` keeps its own `SSL_CTX` reference, the context wrapper carries an
  atomic reference count, and `sctls_srv_ctx_free` releases only the caller's reference. Sessions
  hold their reference until `sctls_srv_free`, so freeing the context does not invalidate live
  sessions. These disposable probes measured reuse sequential and interleaved on one thread with
  `SSL_free` in between. The independent socket/peer measurement of concurrent reuse is
  `V14-concurrent` in §9: four dedicated OS threads called `Session.new` concurrently on one
  shared context and each completed an independent handshake, 4096-byte payload exchange, and clean
  close against its own peer process, with a sequential seed-0 control on the same context; callers
  still serialize `Context.free` against `Session.new`, and no concurrent call is made on one
  session.
- Any refusal or allocation failure releases every partially allocated `SSL_CTX`, `SSL`, BIO,
  ALPN wire buffer, and wrapper; a context or session handle is freed at most once by the Lean
  layer. The Lean layer enforces the post-release checks and canonical `IO.Error` naming of §3
  (`Tls.Server.<operation>` for session operations, `Tls.Server.Session.new` for a freed context)
  before any native call, so a released handle never reaches the bridge.

### Tag and layout constraints

- The `Tls.Server.Error` enum in `c/openssl.c` must match the §7 table exactly in order and tag
  values; `AlpnPolicy` uses `allowNone = 0`, `require = 1`. Existing enums (`Tls.Error` 0-12,
  `Tls.Handshake.Error` 0-5, and the record-free handshake event/phase/suite enums) must never be
  renumbered.
- `Tls.Server.Error.refused` has the same native layout as `Tls.Handshake.Error.refused`: a heap
  constructor object with constructor tag 0, one object field holding the `Option UInt8` alert
  (`none` as `lean_box(0)`, `some` as a `lean_alloc_ctor(1, 1, 0)` carrying a boxed alert), and
  one scalar `uint8` field holding the `Tls.Error` tag at offset `sizeof(void*)`. The constructors
  that carry no fields (`serverCertificate`, `serverKey`, `serverKeyCheck`, `writeAfterShutdown`)
  are boxed nullary scalar constructor indices (`lean_box(tag)`); the alert-carrying constructors
  `noCommonAlpn`, `peerCertificateRequired`, `peerCertificateUntrusted`, `peerCertificateInvalid`,
  and `peerCertificateExpired` are heap constructor objects with one `Option UInt8` alert object
  field. Result wrappers follow the existing bridge convention (`Except.error` tag 0, `Except.ok`
  tag 1; `Option.none` tag 0, `Option.some` tag 1; `HandshakeStep`, `ReadOutcome`, `WriteOutcome`,
  `ShutdownOutcome` tags as already documented in `c/openssl.c`).
- `Tls/Server.lean` imports `Tls.Session` for the shared outcome and error vocabulary and adds the
  server namespace without changing `Tls.Config`, `Tls.Session`, `Tls.Handshake`, or the existing
  bridge entry points and enum tags. It is re-exported from the root `Tls` module.
- The result encoding stays in the existing shape: enum-only types are boxed constructor indices;
  mixed inductive types use heap constructor objects for any value whose constructors carry fields;
  the handle is a `USize` payload behind the Lean wrapper's private closure/cell.

## 9. Conformance driver shape

The server implementation introduces three files, none of which exist at the current base:

- `lakefile.lean` gains an executable `tls-server-contract` (`lean_exe`) whose root module lives
  under `Tls/Test/`, links the existing OpenSSL bridge archive with the shared OpenSSL link
  arguments, and is built on demand (`lake build tls-server-contract`). It is not part of the `Tls`
  library target; the library stays socket-free and runtime-free.
- `tests/server/run.sh` is the conformance runner.
- `fixtures/server/peer.c` is an independent OpenSSL 3.5 client process, sharing no code with the
  bridge.

### Runner conventions (`tests/server/run.sh`)

The runner mirrors `tests/handshake/run.sh` conventions:

- Resolves the repository root from the script location and expects the executable at
  `.lake/build/bin/tls-server-contract`; an absent executable or peer source is a harness error
  (exit 2).
- Generates fresh credentials under a temporary directory for every run: a trusted CA, a server
  leaf signed by it, a client leaf signed by the trusted CA, an alternate CA with an untrusted
  client leaf, an expired client leaf, a not-yet-valid client leaf, a tampered-signature client
  leaf, and malformed certificate/key files (for example non-PEM content) and a mismatched key pair.
  No keys are committed to the repository.
- Compiles `fixtures/server/peer.c` with `${CC:-cc} -O2 -Wall -Wextra -lssl -lcrypto` into the
  temporary directory; a compile failure is a harness error (exit 2).
- Runs one invocation of the driver per peer case over 127.0.0.1 loopback. The driver's Lean test
  carrier owns the loopback socket, accepts the peer connection, and pumps `Tls.Server` with bytes
  read and written on that socket; the peer is an OpenSSL client process connecting to 127.0.0.1.
  No public network is used. A peer case starts one independent client process per connection, or
  one process across several connections for `--connections` cases; `V14-concurrent` starts five
  independent peer processes in order — the sequential seed-0 control and four seeded workers —
  and passes `--evidence-file <temporary path>` to the driver so the runner can check the observed
  OS-thread identities, barrier participants, payload seeds, and timestamps. The `V13-import` case
  is the one exception: it starts no listener or peer, starts no readiness file, and inspects the
  six library modules `Tls.lean`, `Tls/Config.lean`,
  `Tls/Session.lean`, `Tls/Handshake.lean`, `Tls/Server.lean`, and `Tls/Policy.lean` for `Std.Async`
  and `LeanIn` with `Tls/Test/ServerMain.lean` as the affirmative control; it also checks that
  `Tls/Handshake.lean` imports only `Tls.Config`, and the runner compiles
  `tests/server/ImportCheck.lean` with `lake env lean`. For peer cases, the driver coordinates
  listener port and readiness with the runner on a dedicated readiness file, because the result-line
  checks use stdout and stderr: the runner passes `--ready-file <temporary path>`, the driver binds
  127.0.0.1 on an ephemeral port and writes the single newline-terminated line `127.0.0.1:<port>`
  to that file before waiting for the peer, and the runner waits for a valid port line, then starts
  the peer with `--connect 127.0.0.1:<port>`. The readiness and result-line protocols are unchanged
  for `V14-concurrent`.
- Driver result convention matches `tests/handshake/run.sh`'s `invoke_case`: the driver's standard
  output must contain exactly one line, `<case> ok` on exit 0 or `<case> FAIL: <reason>` on exit 1,
  and its standard error must be empty. For peer cases, after both the driver and the peer finish,
  the runner applies those checks (stdout line count exactly 1, stderr empty, result line paired
  with exit status, and exit 2 or a timeout treated as a harness error) and checks the peer's
  structured `key=value` report lines (negotiated ALPN and cipher, verified server subject,
  received fatal alert code, clean-close versus abrupt-end report, and any reported application
  bytes). For `V14-concurrent` it also checks the driver's evidence file; the driver writes no
  evidence lines to stdout or stderr, and missing or malformed evidence is a case failure. The
  `V13-import` driver alone emits its one result line and the runner checks `ImportCheck.lean`. A
  peer-case driver that exits before writing the readiness line, or writes a malformed port, is a
  harness error (exit 2).
- Accepts `--case <id>` (an unknown case exits 2) and optional `--valgrind`. With `--valgrind`,
  memcheck runs require zero definite and indirect leaks; memcheck is also applied to free and
  refusal paths. Exit status is 0 when every selected case passed, 1 when any selected case failed,
  and 2 when the harness could not run.
- Prints one verdict per case and a summary with the case count; peer cases use only ephemeral
  loopback ports and commits no generated files or keys.
- Also runs the unchanged existing checks: the client suite (`tests/suite/run.sh`), bridge suite
  (`tests/bridge/run.sh`), record-free handshake suite (`tests/handshake/run.sh`), and policy check
  (`lake env lean tests/policy/Check.lean`) remain part of the package conformance command; the
  server conformance command itself is
  `lake build tls-server-contract && bash tests/server/run.sh`, run through the repository's flake
  shell as with every toolchain command.

### Independent peer (`fixtures/server/peer.c`)

`peer.c` is a separate process built against OpenSSL 3.5's public API, sharing no code with the
Lean bridge. It is a TLS client that connects to `127.0.0.1:<port>` and supports modes/flags to:

- verify the server certificate against `--ca <file>` (and a server name when verifying), and report
  the RFC 2253 subject of the verified server certificate;
- offer a configured ALPN protocol list (`--alpn <comma-separated>`), or omit the ALPN extension
  entirely (`--no-alpn`);
- optionally present a client certificate and key pair (`--client-cert <file>` and
  `--client-key <file>`), including trusted, untrusted, expired, not-yet-valid, tampered, and
  malformed material;
- cap or force the protocol version (`--max-version` / `--min-version`; default TLS 1.3, with a
  TLS 1.2-only mode for the version-refusal row);
- exchange application bytes in both directions (send a configured payload with `--payload-hex`, a
  generated deterministic pattern with `--payload-pattern <n>`, or that pattern varied by
  `--payload-seed <n>` in 0..255 with default 0 preserving the unseeded pattern byte-for-byte, and
  either echo it back or compare the received bytes);
- observe and report the negotiated ALPN protocol and cipher suite;
- report a received fatal TLS alert code when the handshake is refused;
- distinguish a clean `close_notify` (read returns end-of-stream with orderly shutdown) from an
  abrupt transport end, and report it as a structured line;
- report its own structured `key=value` findings on standard output and its exit status.

`V14-concurrent` runs five independent peer processes against one listener: the sequential seed-0
control peer and four worker peers with seeds 1–4, each sending its own distinct 4096-byte payload;
they connect over loopback as separate processes.

The peer must also be usable to perform a `KeyUpdate` control (flush a scheduled client KeyUpdate
and optionally send application data in the same flight) and to report a zero-NewSessionTicket
control (observing no ticket message and no resumption), so ticket suppression and KeyUpdate can be
observed from the independent side. Every peer report is bounded by a socket timeout so a stalled
server cannot hang the runner.

### Required case coverage

Case IDs are allocated by the implementation; the runner's case list and driver's switch must
cover at least:

1. **Context setup refusals before peer bytes**: missing/empty/NUL server certificate or key path,
   malformed certificate, malformed key, mismatched key pair, empty/malformed/comma/NUL/overlong
   ALPN entries, empty `alpn` with `.require`, `caFile` with `requireClientCert = false`, absent or
   unloadable `caFile` with `requireClientCert = true`, and no trust store with
   `requireClientCert = true`. Each refusal is paired with a complete-pair control and a
   no-client-auth control; setup refusals are shown to put zero handshake bytes on the wire (using a
   byte-counting control connection for the refused configurations, not just the absence of a peer
   report).
2. **ALPN selection**: server preference chooses the first configured entry from a client offer
   whose order differs; `selectedAlpn` reports the chosen protocol (including a multi-protocol
   configuration); a client offering only unmatched protocols gets `.noCommonAlpn (some 120)` and
   the peer receives alert 120; a client offering no ALPN extension under `.allowNone` completes
   with `selectedAlpn = none`; a client offering no ALPN extension under `.require` is refused before
   ServerHello with `.noCommonAlpn (some 120)` and raw alert `15030300020278`; a raw ClientHello
   with a present-but-empty ALPN extension under `.allowNone` is refused
   `.refused .handshake (some 50)` (decode_error, ERR 110) while under `.require` it is refused
   `.noCommonAlpn (some 120)`; a malformed nonempty list (`00 01 00`) is `.refused .handshake
   (some 50)` under both policies; empty `alpn` with `.allowNone` refuses any offered protocol with
   `.noCommonAlpn (some 120)` while accepting a client with no ALPN extension; empty `alpn` with
   `.require` is a setup refusal.
3. **Client-certificate verification**: required-and-trusted completes with `peerSubject?` equal to
   the configured certificate's RFC 2253 subject and a trusted control; missing certificate ->
   `.peerCertificateRequired (some 116)` with peer alert 116; untrusted/self-signed ->
   `.peerCertificateUntrusted (some 48)`; expired -> `.peerCertificateExpired (some 45)`; not yet
   valid -> `.peerCertificateExpired (some 42)`; tampered signature / malformed certificate ->
   `.peerCertificateInvalid` with the measured alert (for example 51) and the whole ERR queue
   drained; each row is paired with a trusted control differing only in the client credential; no
   unverified subject is reported on any refusal.
4. **Bidirectional application records**: handshake completion and drain of the server flight,
   client request echo in both directions, exact ordered payload comparison (a 40,000-byte payload
   exercises partial write at `offset + count` and read chunking), and no output left undrained
   after handshake completion.
5. **Write-half shutdown and close**: `shutdown` reports `queued` and queues a `close_notify` that
   the peer observes as a clean close; every later write returns `.error .writeAfterShutdown`
   including `offset >= length`; reads continue after local shutdown and deliver already-buffered
   peer plaintext before the peer's `close_notify` yields `.ok .eof`; `inputEof` plus no
   `close_notify` yields `.error (.refused .truncated ...)` and never `.ok .eof`; a peer that ends
   abruptly is distinguished from one that sends `close_notify` by the peer report; shutdown before
   the handshake completes reports `refused` and queues no output; writes after peer `close_notify`
   but before local shutdown are still accepted.
6. **KeyUpdate**: an incoming client KeyUpdate (not requested and update-requested, alone and with
   application data in the same flight) is handled transparently by `read`, with data returned when
   present and `wantRead` otherwise; no KeyUpdate error is produced; the answering KeyUpdate
   appears with the next server write, not on `read` or `shutdown`; `SSL_do_handshake` does not
   process a post-handshake KeyUpdate.
7. **Ticket, resumption, and renegotiation suppression**: zero NewSessionTicket messages in server
   output (checked from both server output and the independent client's report), no ticket event or
   second completion, no session cache/resumption behavior, and no renegotiation.
8. **TLS 1.3 only and ordinary handshake alert rows**: a TLS 1.2-only client is refused
   `.refused .protocolVersion (some 70)` (peer alert 70); malformed ClientHello rows (truncated or
   empty) and a malformed ALPN list yield ordinary handshake/record refusals with their measured
   alert codes; the alert-code rows are compared with the independent peer's observed alert.
9. **Context reuse and lifetime**: one context serves sequential sessions and two interleaved
   sessions; freeing one session does not disturb a live session; a session remains usable after
   `Context.free` while a live session holds its reference; `Session.new` on a freed context throws
   the named `IO.Error`; repeated `Context.free` and `Session.free` are idempotent; valgrind reports
   zero definite and indirect leaks over create/refuse/use/free paths. One context also serves four
   dedicated OS threads calling `Session.new` concurrently against four independent peer processes,
   each thread completing its own handshake, payload echo, and clean close, with a sequential
   seed-0 control on the same context in the same invocation; the runner checks the driver's thread
   evidence (four distinct worker ids distinct from the main thread, each worker's `Session.new` and
   handshake observed on its own thread, barrier participants, distinct seeded payloads, and
   timestamps), and `--valgrind` reports zero definite and indirect leaks for the concurrent case.
10. **Unchanged client checks**: the existing `tests/suite/run.sh`, `tests/bridge/run.sh`,
    `tests/handshake/run.sh`, and `tests/policy/Check.lean` checks continue to pass unchanged, and
    the library target's import closure stays free of socket/runtime modules. The import-boundary
    case runs no peer or loopback socket; the driver inspects the library modules and the runner
    compiles `tests/server/ImportCheck.lean`.

## 10. Measured OpenSSL behavior

The following observations were made with OpenSSL 3.5.8 (library version `OpenSSL 3.5.8`) using
disposable in-process memory-BIO probes of a TLS 1.3 server session and an independent OpenSSL
client. They are recorded as version-specific baseline facts: alert codes, `verify_result` values,
and ERR reason numbers can differ across OpenSSL versions, and the bridge must continue to
classify through the documented predicates rather than trusting a single numeric literal. All probes
used memory BIOs in one process on one thread; the socket/peer measurement of concurrent
`Session.new` on one shared context is the `V14-concurrent` conformance case in §9.

### 10.1 Server context setup and key mismatch

- `SSL_CTX_new(TLS_server_method())`, `SSL_CTX_set_min_proto_version(TLS1_3)` and
  `SSL_CTX_set_max_proto_version(TLS1_3)` succeed, as do `SSL_CTX_use_certificate_chain_file` and,
  with the matching key, `SSL_CTX_use_PrivateKey_file` and `SSL_CTX_check_private_key`.
- A mismatched key is rejected at `SSL_CTX_use_PrivateKey_file`: it returns 0 and leaves
  `error:05800074:x509 certificate routines::key values mismatch` (library 11, reason 116). A
  subsequent `SSL_CTX_check_private_key` returns 0 with `error:0A0000BE:SSL routines::no private key
  assigned` (library 20, reason 190). The refusal happens before any `SSL` object or handshake byte.
  If the failed key load is ignored and an `SSL` is created anyway, the missing private key is not
  discovered until ClientHello processing, where OpenSSL fails with `SSL_ERROR_SSL`, ERR reason 258
  (`unsupported protocol`), and an alert 70 record (`15030300020246`). A server context must
  therefore refuse the key load at context creation, not rely on a later handshake failure.
- An `SSL` created over empty memory BIOs with `SSL_set_accept_state` returns `SSL_do_handshake` -1
  with `SSL_ERROR_WANT_READ`, empty error queue, and zero output when no ClientHello is present.
- One `SSL_CTX` was reused across two sequential `SSL` objects and across two interleaved `SSL`
  objects created before their handshakes; `SSL_free` of both sessions left the context usable for a
  new `SSL`. Freeing one of two interleaved sessions left the other session usable for further
  writes, reads, and a clean shutdown. A new session created from the context after both were freed
  completed a handshake. `SSL_CTX` options were `0x40124000` (`SSL_OP_NO_TICKET` and
  `SSL_OP_NO_RENEGOTIATION` set), cache mode was `0`, and NewSessionTicket counter was 0 in the
  sequential, interleaved, and post-free sessions.

### 10.2 ALPN callbacks and empty ALPN encoding

- With `SSL_CTX_set_alpn_select_cb` installed, the callback is called for a client that offers a
  nonempty ALPN list; server preference order controls selection (a server list `h2,http/1.1`
  selected `h2` from client offer `http/1.1,h2`, and selected `http/1.1` from server list
  `http/1.1,h2` with client offer `h2,http/1.1`). Both client and server reported the same selected
  protocol.
- The ALPN select callback is **not called** when the client omits ALPN; the handshake completes
  with no selected protocol and no error. A post-handshake check is too late because the server
  flight (ServerHello and encrypted extensions) has already been emitted.
- With no overlap, returning `SSL_TLSEXT_ERR_ALERT_FATAL` makes OpenSSL emit alert 120
  (`no_application_protocol`), ERR reason 235 (`no application protocol`), and plaintext alert bytes
  `15030300020278`. The server's info callback recorded a write alert 120
  (`SSL_CB_ALERT | SSL_CB_WRITE`, `ret=632`, description low byte `120`), and the client recorded a
  read alert 120.
- For required ALPN when the client omits ALPN or sends an empty ALPN extension/list,
  `SSL_CTX_set_client_hello_cb` with
  `SSL_client_hello_get0_ext(TLSEXT_TYPE_application_layer_protocol_negotiation)` observed:
  - absent extension: `get0_ext` returns 0, `outlen = 0`;
  - zero-length extension: returns 1, `outlen = 0`;
  - empty `ProtocolNameList` (`00 00`): returns 1, `outlen = 2`, bytes `00 00`;
  - a valid client offer `h2`: returns 1, `outlen = 5`, bytes `00 03 02 68 32`.
  Returning `SSL_CLIENT_HELLO_ERROR` with `*al = SSL_AD_NO_APPLICATION_PROTOCOL` (120) for each
  absent/empty case makes OpenSSL emit plaintext `15030300020278` before any ServerHello byte,
  with ERR reason 234 (`callback failed`) and `SSL_ERROR_SSL`; the ALPN select callback is not called.
  The client receives alert 120. The entry value of `*al` is not preserved for arbitrary values:
  leaving it at the default 80 (`internal_error`) emits alert 80 (`15030300020250`), setting 109
  (`missing_extension`) emits alert 40 (`handshake_failure`, `15030300020228`), and only setting 120
  yields alert 120. The refusal must set `*al` explicitly to 120.
- A probe with `client_hello_cb` returning success and `alpn_select_cb` installed confirmed the
  `.allowNone` behavior: an absent ALPN extension leaves the select callback uncalled and completes
  with no selection; a zero-length ALPN extension, an empty `ProtocolNameList` (`00 00`), and a
  malformed list (`00 01 00`) are rejected by OpenSSL's extension decoding before `alpn_select_cb`
  with alert 50 (`decode_error`) and ERR reason 110 (`bad extension`), so the select callback's
  accept (`SSL_TLSEXT_ERR_NOACK`) versus fatal (`SSL_TLSEXT_ERR_ALERT_FATAL`) choice is unreachable
  for those encodings.
- With an empty server ALPN preference list under `.allowNone`, a client offering a protocol reached
  `alpn_select_cb`, where returning `SSL_TLSEXT_ERR_ALERT_FATAL` rejected it with alert 120, while
  an absent ALPN extension left the callback uncalled and completed with no selection.
- OpenSSL's client API `SSL_CTX_set_alpn_protos` rejects a zero-length ALPN entry (returning
  nonzero with no ALPN sent), so no ordinary OpenSSL client emits an empty ALPN extension; the
  zero-length, empty-list (`00 00`), and malformed-list (`00 01 00`) rows were exercised with raw
  ClientHello probes.

### 10.3 Client-certificate verification and alert capture

With `SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL)` and a trust
store containing the client CA, the server's observed outcomes were:

| Client case | Outbound alert | `verify_result` | ERR reason(s) |
| --- | --- | --- | --- |
| Trusted certificate | none | 0 (`ok`) | none |
| Missing certificate | 116 `certificate_required` | 0 (`ok`) | 199 `peer did not return a certificate` |
| Untrusted CA | 48 `unknown_ca` | 20 (`unable to get local issuer certificate`) | 134 `certificate verify failed` |
| Self-signed leaf | 48 `unknown_ca` | 18 (`self-signed certificate`) | 134 `certificate verify failed` |
| Expired | 45 `certificate_expired` | 10 (`certificate has expired`) | 134 `certificate verify failed` |
| Not yet valid | 42 `bad_certificate` | 9 (`certificate is not yet valid`) | 134 `certificate verify failed` |
| Tampered signature | 51 `decrypt_error` | 7 (`certificate signature failure`) | three entries, ending with SSL 134 `certificate verify failed`, preceded by `error:030000EA:digital envelope routines::provider signature failure` (reason 234) and `error:06880006:asn1 encoding routines::EVP lib` (reason 524294) |

Additional verification observations:

- With `SSL_VERIFY_NONE`, a missing client certificate and an untrusted client certificate both
  completed the handshake with no CertificateRequest verification (`verify_result = 0` in both);
  `peer_certificate` was null in the missing case, and an untrusted presented certificate was
  accepted without verification. With `SSL_VERIFY_PEER` but without
  `SSL_VERIFY_FAIL_IF_NO_PEER_CERT`, a missing certificate still completed (`verify_result = 0`),
  while an untrusted presented certificate was refused alert 48. Fail-closed therefore requires
  both flags.
- `verify_result` is 0 in the missing-certificate case; missing detection uses certificate absence
  or ERR reason 199, never `verify_result != OK`.
- `SSL_get1_peer_certificate` after verified completion returned the verified certificate; for a
  certificate with `CN=client` and `O=Trusted`, OpenSSL's one-line form was
  `/CN=client/O=Trusted`, while `X509_NAME_print_ex(..., XN_FLAG_RFC2253, NULL)` produced
  `O=Trusted,CN=client`. In all refused/missing cases the server peer certificate was null.
- TLS 1.3 encrypted post-handshake alerts are not visible in the raw BIO output. An info callback
  installed with `SSL_CTX_set_info_callback` captured `SSL_CB_ALERT | SSL_CB_WRITE` and
  `SSL_CB_ALERT | SSL_CB_READ` events with the description in the low byte of `ret`: for example
  write alert 116 arrived as `where=0x4008`, `ret=628 (0x274)`, description 116; write alert 120 as
  `where=0x4008`, `ret=632 (0x278)`, description 120; read alert 120 as `where=0x4004`. The
  callback receives both write and read alerts, so outbound refusal alerts and inbound peer alerts
  are recorded separately.
- Per-`SSL` alert state attached with `SSL_set_ex_data` using one process-global
  `SSL_get_ex_new_index` slot (index 1 in the probe) was isolated across two `SSL` objects sharing
  one context: the first session's missing-certificate alert 116 stayed on session 1 while session 2
  had zero alerts, with 0 mismatches over 16/21 and 5/6 owner checks in the shared-context probes.
  Reading per-`SSL` state through `SSL_get_ex_data` is therefore safe with a shared context.
- Other measured alert rows from raw or malformed handshakes: a TLS 1.2-only ClientHello against a
  TLS 1.3-only server produced alert 70 (`protocol_version`) with ERR reason 258 (`unsupported
  protocol`) and raw `15030300020246`; a truncated/short ClientHello produced alert 47
  (`illegal_parameter`) with ERR reason 152 (`excessive message size`); an empty ClientHello
  produced alert 50 (`decode_error`) with ERR reason 160 (`length too short`); a ClientHello with a
  bad record version and missing signature algorithms produced alert 109 (`missing_extension`) with
  ERR reason 112 (`missing sigalgs extension`); a ClientHello with record version `0x0309` alone
  returned `WANT_READ` with empty output.

### 10.4 Memory-BIO pump, writes, reads, and shutdown

- `SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER` (`0x3`) enables per-record
  partial writes. Memory BIOs never returned `SSL_ERROR_WANT_WRITE` in the probes: outbound bytes
  accumulated in the write BIO and were drained after each `SSL_do_handshake`, `SSL_write`,
  `SSL_shutdown`, and `SSL_read`.
- A 40,000-byte `SSL_write` returned accepted counts 16,384, 16,384, and 7,232 across three calls,
  with write-BIO output of 16,406, 16,406, and 7,254 bytes (each 16,384-byte plaintext chunk becomes
  a 16,406-byte TLS 1.3 record: 5-byte record header plus 1-byte inner content type and authentication
  tag overhead). Draining after each call yielded the complete 40,000-byte payload in order.
- `SSL_read` honors the requested bound and returns available plaintext: reading the 40,000-byte
  payload in chunks of 100, 1,000, and 15,284 returned those exact lengths (with `SSL_pending`
  16,284, 15,284, then 0), followed by 16,384 and 7,232; a 5,000-byte write was read as 1,000 then
  4,000 bytes with `SSL_pending` 4,000, then 0.
- The first `SSL_shutdown` returned 0, set `SSL_get_shutdown` to `SENT` (1), and queued a 24-byte
  record (`0x17` record of length 19) containing `close_notify`. A second `SSL_shutdown` before the
  peer's `close_notify` returned -1 with `SSL_ERROR_WANT_READ` and queued nothing. After a peer
  `close_notify` was received, `SSL_shutdown` returned 1 and set `SENT|RECEIVED` (3).
- Reading after local shutdown continued to deliver already-buffered peer application data: a
  10-byte peer record produced `SSL_read` = 10 after the server had issued its `SSL_shutdown`.
- A peer `close_notify` produced `SSL_read` = 0 with `SSL_get_error` = `SSL_ERROR_ZERO_RETURN` (6)
  and `SSL_get_shutdown` = `RECEIVED` (2); a second `SSL_shutdown` after receiving it returned 1
  with no new output.
- `SSL_write` after the local `SENT` shutdown failed with `SSL_ERROR_SSL` and ERR reason 207
  (`error:0A0000CF:SSL routines::protocol is shutdown`); the same failure appeared after a full
  bidirectional shutdown. Writing after receiving the peer's `close_notify` but before local
  shutdown succeeded: `SSL_write` returned 1 and queued a 23-byte application record, and the
  following `SSL_shutdown` returned 1 with 47 bytes pending (application record plus `close_notify`).
- Abrupt transport EOF with the read BIO's eof return set to 0 produced `SSL_read` = 0 with
  `SSL_ERROR_SSL` (1), ERR reason 294 (`error:0A000126:SSL routines::unexpected eof while reading`),
  `SSL_get_shutdown` = 0 (no `RECEIVED_SHUTDOWN`), `SSL_is_init_finished` = 0, and a 24-byte alert
  record queued in the write BIO. A second `SSL_read` returned -1 with `SSL_ERROR_SYSCALL` (5). The
  same 294 classification appeared for a partial record followed by EOF, for a complete application
  record followed by EOF (first read returned the data, second read gave 294), and after local
  `SENT` shutdown when the peer ended abruptly (`SSL_get_shutdown` stayed `SENT` and the 24-byte
  alert or close record remained pending if not drained). `SSL_read` returning 0 therefore is not
  by itself a clean close.
- Feeding a partial record and then EOF also gave `SSL_read` = 0, `SSL_ERROR_SSL`, ERR 294 and a
  pending 24-byte alert, confirming that record-boundary truncation and transport truncation share
  the unexpected-EOF classification.
- With the read BIO left at `BIO_set_mem_eof_return(read_bio, -1)` and no bytes buffered,
  `SSL_read` returned -1 with `SSL_ERROR_WANT_READ`; switching to eof return 0 without reporting
  `inputEof` therefore changes WANT_READ into unexpected EOF. The bridge must set the read BIO's eof
  return to 0 only when the caller signals `inputEof`.

### 10.5 KeyUpdate

- Incoming KeyUpdate messages are processed transparently by `SSL_read` in OpenSSL 3.5.8. Feeding a
  KeyUpdate record alone caused `SSL_read` to return -1 with `SSL_ERROR_WANT_READ`, an empty error
  queue, and no `SSL_ERROR_WANT_KEY_UPDATE`; feeding KeyUpdate together with an application record
  caused `SSL_read` to return the application data in the same call. The handshake-message callback
  observed the incoming KeyUpdate (`handshake_type=24`, length 5) during `SSL_read`.
- A KeyUpdate with update-requested notification (`SSL_key_update(ssl, SSL_KEY_UPDATE_REQUESTED)`)
  was likewise read transparently: after the read returned `WANT_READ` with no output queued,
  `SSL_do_handshake` returned 1 without producing bytes or consuming the pending record, and the
  next server `SSL_write` produced 61 bytes containing a KeyUpdate record plus the application
  record. Calling `SSL_shutdown` after the requested KeyUpdate (before any server write) queued only
  the 24-byte `close_notify`, not a KeyUpdate answer. A server `SSL_do_handshake` called after a
  KeyUpdate record was fed left the 27-byte KeyUpdate unread in the read BIO; the following
  `SSL_read` processed it.
- On the client side used as the probe's peer, `SSL_key_update` only scheduled the KeyUpdate;
  `SSL_do_handshake` flushed it into a 27-byte encrypted record. The server's answer to a requested
  client KeyUpdate is deferred until the next server write.
- NewSessionTicket counter remained 0 in all probe sessions with `SSL_OP_NO_TICKET`,
  `SSL_CTX_set_num_tickets(ctx, 0)`, and session cache off; no type-4 ticket message was emitted.

### 10.6 Limits of these observations

- All probe endpoints ran in one process over memory BIOs; no socket-level, cross-process, or
  packet-boundary behavior was measured in these probes. The loopback conformance driver described in
  §9 is the independent-peer check.
- The present-but-empty and malformed ALPN rows used raw ClientHello probes and no full handshake;
  OpenSSL's client API refuses zero-length ALPN entries, so ordinary client behavior for those
  encodings could not complete a handshake.
- Concurrent use was measured only as `V14-concurrent` (§9): one immutable context shared across
  four dedicated OS threads calling `Session.new` concurrently on loopback against five independent
  OpenSSL peer processes (one sequential seed-0 control and four seeded workers), each session
  completing a handshake, echoing its own distinct 4096-byte payload, and closing cleanly, with
  observed distinct OS-thread identities and zero definite and indirect leaks under valgrind. The
  sharing rule still rests on immutable context configuration, atomic reference counting,
  independent sessions, and OpenSSL's documented `SSL_CTX` thread safety. No concurrent call is
  made on one session, `Context.free` must be serialized against `Session.new`, and no claim is
  made about arbitrary thread counts, performance, or lock freedom.
- Alert codes, `verify_result` values, ERR reason numbers, record sizes, and callback event encodings
  are OpenSSL 3.5.8 observations. Different OpenSSL releases in the supported 3.5+ range may change
  numeric details; the classification predicates (certificate absence/ERR 199, verify result groups,
  ERR `unexpected_eof`, ERR `protocol is shutdown`, captured alert descriptions) are the contract.
- The server is TLS 1.3 only; no measured TLS 1.2 server behavior is part of this contract.
- The probes did not measure 0-RTT/early data, SNI selection, OCSP stapling, CRL configuration, or
  post-handshake client authentication on the server (none are in this cut).

## 11. Settled decisions and out-of-scope limits

The following decisions are settled for consumers of `Tls.Server`; there are no unresolved API
questions in this record.

1. **Context sharing across worker lanes.** One immutable `Context` may be shared by multiple lanes
   or threads for concurrent `Session.new`; sessions never share an `SSL` object. The context is
   atomically reference-counted: the context handle holds one reference, each session holds its own
   until freed, and `Context.free` is idempotent and serialized against `Session.new`. Existing
   sessions survive `Context.free`. This rule is measured by `V14-concurrent` (§9) with four
   dedicated OS threads and independent peers; a `Session` remains one caller at a time, and the
   measurement makes no claim about arbitrary thread counts, performance, or lock freedom.
2. **Per-connection handover across HTTP/1.1 upgrade.** A `Session` carries no runtime or lane
   binding and retains no socket or transport. It is driven by one caller at a time and one
   direction at a time, and moves between lanes only by exclusive handoff with no concurrent calls.
   The connection and its session can therefore travel together through an upgrade handover without
   exposing or retaining raw transport.
3. **No-ALPN policy and selected protocol.** Policy is explicit: `.allowNone` completes with
   `selectedAlpn = none` when the client omits the ALPN extension; `.require` refuses absent ALPN
   and a present-but-empty ALPN extension (zero-length data or empty `ProtocolNameList` `00 00`)
   before ServerHello with `.noCommonAlpn (some 120)` using the ClientHello callback. A
   present-but-empty or malformed ALPN extension under `.allowNone` is not a no-selection success:
   OpenSSL's decoder rejects it before `alpn_select_cb` as `.refused .handshake (some 50)`
   (decode_error, ERR 110). Server preference order controls selection among offered protocols.
   Empty `alpn` is a setup refusal under `.require` and valid under `.allowNone`, where any offered
   protocol is refused alert 120 and a client omitting ALPN completes with none.
4. **Client-certificate refusal taxonomy and subject format.** Verification is fail-closed only when
   `requireClientCert = true`, against the platform trust store plus optional `caFile`, with no
   hostname check and no post-handshake authentication. Missing is `peerCertificateRequired`
   (detected by certificate absence/ERR 199, not `verify_result`), expired/not-yet-valid is
   `peerCertificateExpired`, untrusted chains are `peerCertificateUntrusted`, and malformed or other
   invalid verification is `peerCertificateInvalid`; every refusal carries the associated alert
   defined in §3 and drains the whole ERR queue. The verified subject is RFC 2253 UTF-8 from the verified
   certificate only, and `none` otherwise. The trust store is probed only for mTLS; a `caFile` with
   `requireClientCert = false` is refused as unused.
5. **Write-half shutdown and write refusal.** The first `shutdown` call closes the write half; all
   later writes return `.error .writeAfterShutdown`, including at an end offset. `shutdown` reports
   `queued` when `close_notify` is in `takeOutput`, wants when no alert was queued yet, and
   `refused` when no alert can be produced (for example before handshake completion). Reads,
   `takeOutput`, `feed`, and retried `shutdown` continue after local shutdown. Writes remain allowed
   after receiving peer `close_notify` until local shutdown.
6. **Truncation versus clean close.** Only the peer's `close_notify` yields `.ok .eof`. A transport
   that ends after `inputEof` without `close_notify` yields `.error (.refused .truncated alert)` and
   is never reported as a clean close; classification uses OpenSSL's unexpected-EOF reason rather
   than a zero return value alone. A pending alert queued by an abrupt end remains drainable.
7. **Shared versus server-specific errors.** `Tls.Server.Error` owns the server-specific refusals
   and tags 0-9, including `refused (error : Tls.Error) (alert : Option UInt8)`. `Tls.Error` keeps
   tags 0-12 and `Tls.Handshake.Error` keeps tags 0-5, both unchanged; server refusals are not
   appended to `Tls.Error`, so existing exhaustive matches stay stable.
8. **No shared `Session` abstraction.** `Tls.Server.Session` is separate from `Tls.Session` and
   `Tls.Handshake.Session`, reusing only the shared outcome and error vocabulary. `Tls.Handshake`'s
   extension-0x39 slot and terminal `keyUpdate` semantics are untouched.
9. **KeyUpdate and suppression.** Incoming TLS 1.3 KeyUpdate is transparent; there is no server
   `keyUpdate` error. OpenSSL queues the answer to an update-requested KeyUpdate before the next
   server write, not on `read` or `shutdown`; `SSL_do_handshake` does not process it. NewSessionTicket
   and resumption are suppressed (zero tickets, cache off, no resumption), renegotiation is disabled,
   and SNI is not selected or reported.
10. **Conformance names and driver surface.** `tls-server-contract` (on-demand executable), 
    `tests/server/run.sh`, and `fixtures/server/peer.c` are the fixed names and shapes. The test
    driver owns the loopback socket as its carrier; the library remains socket-free and runtime-free.
    The server conformance command is `lake build tls-server-contract && bash tests/server/run.sh`,
    with `tests/suite/run.sh`, `tests/bridge/run.sh`, `tests/handshake/run.sh`, and
    `tests/policy/Check.lean` unchanged alongside it.

Explicitly out of scope for this cut:

- `abandon` and abandoned-write state on the server session (the first cut has only `free`);
- TLS 1.2 or earlier server sessions, 0-RTT/early data, session tickets, resumption, and
  post-handshake authentication;
- SNI-based certificate selection or reporting, multiple certificates, and ALPN protocol-list
  mutation after context creation;
- OCSP stapling, certificate-status configuration, CRL configuration, and client-certificate
  identity checks beyond chain/validity/signature verification (no client hostname check);
- negotiated cipher-suite or protocol-version accessors
  (`selectedAlpn` and `peerSubject?` are the only negotiated/verified accessors);
- reader-facing documentation advertising of the server session (a separate documentation change).
