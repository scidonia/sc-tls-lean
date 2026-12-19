module

public import Tls.Config

/-!
The record-free TLS 1.3 handshake session: one handle over the OpenSSL TLS 1.3 handshake callback
bridge in `c/openssl.c`, exporting handshake message bytes and traffic secrets instead of a TLS record
stream.

A `Tls.Handshake.Session` owns no transport and no socket, and performs no application I/O. The caller
keeps its datagram transport and moves handshake message bytes through the handle:

* `feed phase bytes` hands received handshake message bytes at the named TLS phase to the session;
* `drive` advances the handshake without blocking and queues the outbound handshake messages, the
  per-direction traffic secrets, and the completion record as events;
* `drain` copies and clears those events in order;
* `abort` discards the session, clearing queued events immediately;
* `free` releases the native state and is the only release, valid after `abort` or a terminal error.

No TLS record framing, memory BIO, socket, or application plaintext is exposed. Nothing here opens,
reads, or writes a socket, waits on one, or calls back into Lean, so a single-threaded carrier, a
thread-pool executor, and plain blocking `IO` can all drive the same session. The module imports no
concurrency runtime, and the public surface contains no QUIC-named protocol vocabulary: `Phase` names
the TLS phases, and the consumer maps them to whatever stages its transport uses.

## Phases, input, and output

`Phase` has the four TLS phases: `plaintext`, `early`, `handshake`, and `application`. 0-RTT early
secrets are not implemented in this module, so feeding `early` input or feeding a phase other than the
one the handshake currently expects is refused as `handshake` without ending the session. Outbound
handshake message bytes are queued as `Event.output` chunks tagged with the TLS phase they belong to;
a chunk is one handshake message fragment with no TLS record header. TLS 1.3 cipher suite, key
schedule, and handshake message handling belong to OpenSSL; this bridge exposes no key derivation.

## Secrets, completion, and the extension 0x39 payload

`Event.secret` carries each per-direction traffic secret as it is established, with the TLS phase,
the TLS-named direction (`clientToServer` or `serverToClient`), the negotiated cipher suite, and the
raw secret bytes. Handshake and application secrets are exported for both roles.

`Event.complete` is queued once, only after the handshake authenticated the peer and the negotiated
ALPN and cipher suite were checked. It carries the negotiated ALPN protocol, the negotiated cipher
suite, and the peer's opaque extension 0x39 payload as `Option ByteArray`: `none` when the peer sent no
such extension, `some bytes` when it did (including `some` of an empty array). The payload is never
interpreted and never exposed before authenticated completion. The local payload configured through
`Config.extensionPayload` is sent as the extension's opaque bytes before completion; an empty local
payload presents a zero-length extension, because OpenSSL's TLS 1.3 handshake layer carries that
extension for every session. NewSessionTicket and resumption are suppressed and expose no event or
state.

## Refusals and terminal state

`Error` reuses `Tls.Error` for configuration, verification, and handshake refusals and pairs each
refusal with the last outbound TLS alert code OpenSSL attempted to send, if any. Server-role identity
load failures are the distinct `serverCertificate`, `serverKey`, and `serverKeyCheck` errors, and a
client that omits the required client certificate is `peerCertificateRequired` with its outbound alert
code. Alert bytes never appear in drained handshake output, and a refusal queues no `Event.complete`.
Application-phase incoming KeyUpdate messages are detected by per-phase handshake-message framing over
the fed bytes, independent of how the bytes were chunked, and reported as the distinct terminal
`Error.keyUpdate`; a KeyUpdate ends the session for protocol calls.

After `abort` or a terminal error, `feed` and `drive` fail with an `IO.Error` naming the operation;
`drain` after `abort` returns an empty array and after a terminal error returns only events queued
before it; `free` remains callable and idempotent. A call on a released session fails with an `IO.Error`
naming the operation instead of reaching the native handle. One caller serializes calls per session.
-/

public section

namespace Tls.Handshake

/-- The TLS phase of a handshake message or traffic secret. -/
inductive Phase where
  | plaintext
  | early
  | handshake
  | application
  deriving BEq, Repr

/-- The role of the local endpoint in the handshake. -/
inductive Role where
  | client
  | server
  deriving BEq, Repr

/-- The TLS direction of a traffic secret, named by endpoint rather than by read/write. -/
inductive Direction where
  | clientToServer
  | serverToClient
  deriving BEq, Repr

/-- The three TLS 1.3 cipher suites this bridge can negotiate. -/
inductive CipherSuite where
  | aes128GcmSha256
  | chacha20Poly1305Sha256
  | aes256GcmSha384
  deriving BEq, Repr

/-- One per-direction traffic secret at a TLS phase, with the negotiated cipher suite attached. -/
structure Secret where
  phase : Phase
  direction : Direction
  suite : CipherSuite
  bytes : ByteArray
  deriving BEq

/-- The authenticated completion of a handshake: the negotiated ALPN protocol, the negotiated cipher
suite, and the peer's opaque extension 0x39 payload. The peer payload is `none` when the peer sent no
such extension and `some bytes` when it did, including `some` of an empty array; it is never
interpreted. -/
structure Complete where
  alpn : String
  suite : CipherSuite
  extensionPayload : Option ByteArray
  deriving BEq

/-- One event queued by the session and returned by `drain`. -/
inductive Event where
  | output (phase : Phase) (bytes : ByteArray)
  | secret (secret : Secret)
  | complete (complete : Complete)
  deriving BEq

/-- Why a handshake session refused a call. `refused` carries the shared `Tls.Error` classification and
the last outbound TLS alert code OpenSSL attempted to send for this session, if any; `keyUpdate` is the
distinct terminal refusal for an incoming application-phase TLS 1.3 KeyUpdate message.
`serverCertificate`, `serverKey`, and `serverKeyCheck` are server-role identity load or match refusals
reported by `new` before any handshake byte. `peerCertificateRequired` is the server-role refusal for a
client that did not present a client certificate, with the last outbound TLS alert code if any. -/
inductive Error where
  | refused (error : Tls.Error) (alert : Option UInt8)
  | keyUpdate
  | serverCertificate
  | serverKey
  | serverKeyCheck
  | peerCertificateRequired (alert : Option UInt8)
  deriving BEq, Repr

namespace Error

/-- The last outbound TLS alert code carried by a refusal, or `none` when no alert was captured. -/
def alert? : Error → Option UInt8
  | .refused _ alert => alert
  | .peerCertificateRequired alert => alert
  | .keyUpdate | .serverCertificate | .serverKey | .serverKeyCheck => none

end Error

/-- One handshake session's configuration. `tls` is the shared `Tls.Config` policy. For the `client`
role, `tls.host` is the verified peer name, `tls.caFile` extends the platform trust store,
`tls.clientCertFile`/`tls.clientKeyFile` are the optional local identity pair, `tls.alpn` is the
client ALPN offer (required nonempty), and `tls.postHandshakeAuth` opts into post-handshake
authentication.
For the `server` role, `serverCertFile` and `serverKeyFile` are the required local certificate and
key pair, `tls.caFile` extends the same platform trust store used to verify the client certificate
(fail-closed, with no hostname check), `tls.alpn` is the server's supported protocol list in
preference order (required nonempty; the server selects the first entry the client offered), and
`tls.host` and `tls.postHandshakeAuth` are ignored. The client identity pair and the server identity
pair are role-exclusive: supplying the other role's credentials is refused `setup`.
`cipherSuites` is the offered TLS 1.3 cipher-suite list in preference order, defaulting to
AES-128-GCM-SHA256 followed by CHACHA20-POLY1305-SHA256; an empty list is refused `setup`.
`extensionPayload` is the local opaque extension 0x39 payload sent before the handshake; an empty
array presents a zero-length extension and nonempty bytes are sent verbatim. -/
structure Config where
  tls : Tls.Config
  role : Role := .client
  cipherSuites : Array CipherSuite := #[.aes128GcmSha256, .chacha20Poly1305Sha256]
  extensionPayload : ByteArray := ByteArray.empty
  serverCertFile : Option String := none
  serverKeyFile : Option String := none

/-- The native handshake session pointer, carried as a `USize`. It is produced only by
`sctlsHsNew` and released only by `sctlsHsFree`. -/
private abbrev Handle := USize

/-- The native session's state: the bridge pointer, whether `free` released it, whether `abort`
discarded it, and whether a terminal error ended protocol calls. -/
private structure State where
  handle : Handle
  released : Bool
  aborted : Bool
  failed : Bool

/-- One record-free TLS 1.3 handshake session. Its constructor is private, so `new` is the only way
to obtain one, and the native state stays behind a private mutable cell. `free` is the only release. -/
structure Session where private mk ::
  private state : IO.Ref State

/-! ## The bridge interface

Each native entry point transfers only caller-visible data and never calls into Lean. The arguments
the bridge borrows are marked `@&`, as the C declarations are borrowed. The native error carrier has
the constructor layout documented in `c/openssl.c`. -/

@[extern "sctls_hs_new"]
private opaque sctlsHsNew (host : @& String) (caFile : @& Option String)
    (clientCertFile : @& Option String) (clientKeyFile : @& Option String)
    (serverCertFile : @& Option String) (serverKeyFile : @& Option String)
    (alpnCsv : @& String) (cipherSuites : @& ByteArray)
    (extensionPayload : @& ByteArray) (postHandshakeAuth : Bool) (isServer : Bool) :
    IO (Except Error Handle)

@[extern "sctls_hs_feed"]
private opaque sctlsHsFeed (handle : Handle) (phase : USize) (bytes : @& ByteArray) :
    IO (Except Error Unit)

@[extern "sctls_hs_drive"]
private opaque sctlsHsDrive (handle : Handle) : IO (Except Error Unit)

@[extern "sctls_hs_drain"]
private opaque sctlsHsDrain (handle : Handle) : IO (Array Event)

@[extern "sctls_hs_abort"]
private opaque sctlsHsAbort (handle : Handle) : IO Unit

@[extern "sctls_hs_free"]
private opaque sctlsHsFree (handle : Handle) : IO Unit

namespace Session

/-- Encode a cipher suite for the bridge's ordered suite list. -/
private def suiteTag : CipherSuite → UInt8
  | .aes128GcmSha256 => 0
  | .chacha20Poly1305Sha256 => 1
  | .aes256GcmSha384 => 2

/-- Encode a TLS phase for the bridge's phase-tagged queues and framing state. -/
private def phaseTag : Phase → USize
  | .plaintext => 0
  | .early => 1
  | .handshake => 2
  | .application => 3

/-- Refuse a released session with the operation-naming error, or return its state. -/
private def guardReleased (cell : IO.Ref State) (operation : String) : IO State := do
  let state ← cell.get
  if state.released then
    throw <| IO.userError s!"Tls.Handshake.{operation}: the session was already freed"
  else
    pure state

/-- The native handle for a protocol operation, refusing a released, aborted, or terminally failed
session before any native call. -/
private def guardHandle (cell : IO.Ref State) (operation : String) : IO Handle := do
  let state ← guardReleased cell operation
  if state.aborted then
    throw <| IO.userError s!"Tls.Handshake.{operation}: the session was aborted"
  else if state.failed then
    throw <| IO.userError s!"Tls.Handshake.{operation}: the session has a terminal error"
  else
    pure state.handle

/-- Mark a session terminally failed after a refusal that ends protocol calls. -/
private def markFailed (cell : IO.Ref State) : IO Unit := do
  let state ← cell.get
  if !state.released && !state.failed then
    cell.set { state with failed := true }

/-- Release the native session once. Idempotent: a released state is left alone. -/
private def release (cell : IO.Ref State) : IO Unit := do
  let state ← cell.get
  if state.released then
    pure ()
  else do
    cell.set { state with released := true }
    sctlsHsFree state.handle

end Session

/-- Open a handshake session for `cfg`. Each role refuses the other role's credential fields as
`setup` before any native state is allocated or any handshake byte produced; the server role also
requires both `serverCertFile` and `serverKeyFile`, while the client role keeps the optional
both-or-neither client identity pair. The shared `Tls.Config.alpnCsv` refuses an empty or
comma-bearing ALPN entry as `setup`; both roles require a nonempty ALPN list and a nonempty
`cipherSuites` override. The bridge then applies the same trust-store, `caFile`, host (client role),
identity, and ALPN policy as `Tls.Session`, refusing configuration errors before any handshake byte;
server identity load or match failures are returned directly as `serverCertificate`, `serverKey`, or
`serverKeyCheck`. -/
def new (cfg : Config) : IO (Except Error Session) := do
  let isServer := cfg.role == .server
  let roleShapeOk :=
    if isServer then
      cfg.tls.clientCertFile.isNone && cfg.tls.clientKeyFile.isNone
        && cfg.serverCertFile.isSome && cfg.serverKeyFile.isSome
    else
      cfg.tls.clientCertFile.isSome == cfg.tls.clientKeyFile.isSome
        && cfg.serverCertFile.isNone && cfg.serverKeyFile.isNone
  if !roleShapeOk then
    pure (.error (.refused .setup none))
  else
    match cfg.tls.alpnCsv with
    | .error error => pure (.error (.refused error none))
    | .ok alpnCsv =>
      if cfg.tls.alpn.isEmpty || cfg.cipherSuites.isEmpty then
        pure (.error (.refused .setup none))
      else
        let suites := ByteArray.mk (cfg.cipherSuites.map Session.suiteTag)
        match ← sctlsHsNew cfg.tls.host cfg.tls.caFile cfg.tls.clientCertFile
            cfg.tls.clientKeyFile cfg.serverCertFile cfg.serverKeyFile
            alpnCsv suites cfg.extensionPayload cfg.tls.postHandshakeAuth isServer with
        | .error error => pure (.error error)
        | .ok handle =>
          let cell ← IO.mkRef
            ({ handle := handle, released := false, aborted := false, failed := false } : State)
          pure (.ok { state := cell })

/-- Hand received handshake message bytes to the session at the named TLS phase. The phase must be
the one the handshake currently expects (the initial `plaintext` phase, then `handshake`, then
`application`); an inconsistent phase or `early` before 0-RTT exists is refused as `handshake` before
any byte is queued, leaving the session usable. Transcript-framed application-phase bytes are checked
for an incoming KeyUpdate message and refused with the terminal `keyUpdate` error. -/
def feed (s : Session) (phase : Phase) (bytes : ByteArray) : IO (Except Error Unit) := do
  let handle ← Session.guardHandle s.state "feed"
  match ← sctlsHsFeed handle (Session.phaseTag phase) bytes with
  | .error .keyUpdate =>
    Session.markFailed s.state
    pure (.error .keyUpdate)
  | .error error => pure (.error error)
  | .ok () => pure (.ok ())

/-- Advance the handshake without blocking. Outbound handshake message bytes, traffic secrets, and the
authenticated completion event are queued for `drain`; a fatal refusal is returned once and ends
protocol calls on the session. A handshake that wants input or has completed without a new
post-handshake message returns `.ok ()`. -/
def drive (s : Session) : IO (Except Error Unit) := do
  let handle ← Session.guardHandle s.state "drive"
  match ← sctlsHsDrive handle with
  | .error error =>
    Session.markFailed s.state
    pure (.error error)
  | .ok () => pure (.ok ())

/-- Copy and clear the session's queued events in order. After `abort` this returns an empty array;
after a terminal refusal it returns only events queued before the refusal. A released session fails
with an `IO.Error` naming `Tls.Handshake.drain`. -/
def drain (s : Session) : IO (Array Event) := do
  let state ← Session.guardReleased s.state "drain"
  if state.aborted then
    pure #[]
  else
    sctlsHsDrain state.handle

/-- Discard the session: clear queued events and input immediately, and make further `feed`/`drive`
calls fail with an `IO.Error` naming the operation. `drain` returns an empty array afterward. Abort is
idempotent and does not release the native handle; the caller still calls `free`. -/
def abort (s : Session) : IO Unit := do
  let state ← Session.guardReleased s.state "abort"
  unless state.aborted do
    s.state.set { state with aborted := true }
    sctlsHsAbort state.handle

/-- Release the native session. Idempotent and valid after `abort` or a terminal refusal: a second
call does nothing. Calls after it fail with an `IO.Error` naming the operation. -/
def free (s : Session) : IO Unit := do
  Session.release s.state

end Tls.Handshake
