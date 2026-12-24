module

public import Tls.Session

/-!
The runtime-free server-side TLS record session: one validated immutable context and one per-connection
session over the OpenSSL bridge in `c/openssl.c`.

A `Context` is created once with `Context.new` and shared read-only across connections. It carries the
server certificate chain and private key, optional fail-closed client-certificate verification against
the platform trust store plus an optional CA file, the server ALPN preference list, and the no-ALPN
policy. `Context.new` validates the configuration shape before any native call and every refusal happens
before any handshake byte can exist.

A `Session` owns no transport and performs no I/O. The caller keeps its socket and moves bytes through
the handle: `feed` hands received ciphertext to the session, `takeOutput` returns ciphertext the session
wants sent, and `read`/`write` move application plaintext. The server is TLS 1.3 only, selects ALPN by
server preference, verifies a required client certificate fail-closed, and exposes the verified subject
in RFC 2253 form only after completed verification. Nothing here opens, reads, or writes a socket, waits
on one, or calls back into Lean, and the library imports no concurrency runtime.

## Driving a session

Every call that can make progress is non-blocking: it reports what the session needs next instead of
waiting. A caller loop performs one call, drains `takeOutput` until it returns an empty array, and only
then waits for the peer.

* Create a session with `Session.new`; it produces no output and queues no handshake byte.
* Advance the handshake with `Session.handshake`. After *every* call, including `complete`, call
  `Session.takeOutput` repeatedly until it returns an empty array. A completed handshake queues the
  server's final flight, so the caller still drains it after `complete`.
* `wantInput` means the handshake cannot advance until received ciphertext is passed to `Session.feed`;
  `wantOutput` means it cannot advance until the ciphertext `takeOutput` returned has been sent.
* Once the handshake has completed, `read` and `write` report `wantRead`/`wantWrite` the same way: feed
  the ciphertext that arrived, or send the ciphertext that was taken, and retry the call.
* `Session.inputEof` tells the session that the transport ended. Call it once, after every received byte
  has been fed. Only then can `read` tell the peer's `close_notify` from a stream that stopped mid-way.
* `Session.shutdown` starts this side's close. `queued` means the server's `close_notify` is in
  `takeOutput` and must be sent; the peer's answering `close_notify` then reads as `eof`.
  `wantRead`/`wantWrite` mean no alert was queued yet and the same call may be retried after that
  direction moves. `refused` means the session produced no `close_notify` — for example before the
  handshake completed — so the peer sees an abrupt end and the caller must not report a clean close.
  The first `shutdown` call closes the write half regardless of its outcome; every later `write`
  returns `.error .writeAfterShutdown`, including at an offset at the end of the buffer.
* `free` is the sole and idempotent release. A call on a freed session fails with an `IO.Error` naming
  the operation instead of reaching the released native handle; `Context.free` is idempotent too, and
  `Session.new` on a freed context throws an `IO.Error` naming `Tls.Server.Session.new` and the release.

Incoming TLS 1.3 KeyUpdate is handled transparently by `read` and has no server error constructor. An
answered KeyUpdate is queued with the next server `write`, not on `read` or `shutdown`. NewSessionTicket
and resumption are suppressed, renegotiation is disabled, and SNI selects nothing.
-/

public section

namespace Tls.Server

/-- How the server treats a client that offers no ALPN extension. -/
inductive AlpnPolicy where
  /-- A client offering no ALPN extension completes with `selectedAlpn = none`. -/
  | allowNone
  /-- An ALPN protocol must be negotiated; an absent or empty ALPN extension is refused. -/
  | require
  deriving BEq, Repr

/-- One server context's configuration. `serverCertFile` is a PEM server certificate chain path and
`serverKeyFile` is the matching PEM private key path. `caFile` extends the platform trust store for
client-certificate verification and is permitted only when `requireClientCert` is true.
`requireClientCert` enables fail-closed verification of the client certificate. `alpn` is the supported
ALPN protocol list in server preference order, and `alpnPolicy` decides how a client that offers no ALPN
extension is treated. -/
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

/-- Why a server operation refused. The constructor order is the native tag order of `c/openssl.c`:

* `refused`: a shared `Tls.Error` classification with the associated alert code, if any
* `serverCertificate`: the server certificate file could not be loaded
* `serverKey`: the server private-key file could not be loaded
* `serverKeyCheck`: the server private key does not match the server certificate
* `noCommonAlpn`: no ALPN protocol was acceptable, or none was offered under `require`
* `peerCertificateRequired`: the required client certificate was absent
* `peerCertificateUntrusted`: the client chain did not verify to a trusted anchor
* `peerCertificateInvalid`: the client certificate was malformed or otherwise invalid
* `peerCertificateExpired`: the client certificate was expired or not yet valid
* `writeAfterShutdown`: a write was attempted after write-half shutdown began -/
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

namespace Error

/-- The associated TLS alert code carried by a refusal, or `none` when the constructor carries none. -/
def alert? : Error → Option UInt8
  | .refused _ alert => alert
  | .noCommonAlpn alert => alert
  | .peerCertificateRequired alert => alert
  | .peerCertificateUntrusted alert => alert
  | .peerCertificateInvalid alert => alert
  | .peerCertificateExpired alert => alert
  | .serverCertificate | .serverKey | .serverKeyCheck | .writeAfterShutdown => none

end Error

/-- The native context pointer, carried as a `USize`. It is produced only by `sctlsSrvCtxNew` and
released only by `sctlsSrvCtxFree`. -/
private abbrev ContextHandle := USize

/-- The native session pointer, carried as a `USize`. It is produced only by `sctlsSrvNew` and
released only by `sctlsSrvFree`. -/
private abbrev SessionHandle := USize

/-! ## The bridge interface

Each native entry point transfers only caller-visible data and never calls into Lean. The arguments the
bridge borrows are marked `@&`, as the C declarations are borrowed. The native error carrier has the
constructor layout documented in `c/openssl.c`. -/

@[extern "sctls_srv_ctx_new"]
private opaque sctlsSrvCtxNew (serverCertFile : @& String) (serverKeyFile : @& String)
    (caFile : @& Option String) (requireClientCert : Bool) (alpnCsv : @& String)
    (alpnPolicy : UInt8) : IO (Except Error ContextHandle)

@[extern "sctls_srv_ctx_free"]
private opaque sctlsSrvCtxFree (handle : ContextHandle) : IO Unit

@[extern "sctls_srv_new"]
private opaque sctlsSrvNew (ctxHandle : ContextHandle) : IO (Except Error SessionHandle)

@[extern "sctls_srv_handshake"]
private opaque sctlsSrvHandshake (handle : SessionHandle) : IO (Except Error Tls.HandshakeStep)

@[extern "sctls_srv_feed"]
private opaque sctlsSrvFeed (handle : SessionHandle) (ciphertext : @& ByteArray) :
    IO (Except Error Unit)

@[extern "sctls_srv_input_eof"]
private opaque sctlsSrvInputEof (handle : SessionHandle) : IO Unit

@[extern "sctls_srv_take_output"]
private opaque sctlsSrvTakeOutput (handle : SessionHandle) : IO ByteArray

@[extern "sctls_srv_read"]
private opaque sctlsSrvRead (handle : SessionHandle) (max : USize) :
    IO (Except Error Tls.ReadOutcome)

@[extern "sctls_srv_write"]
private opaque sctlsSrvWrite (handle : SessionHandle) (plaintext : @& ByteArray)
    (offset : USize) : IO (Except Error Tls.WriteOutcome)

@[extern "sctls_srv_shutdown"]
private opaque sctlsSrvShutdown (handle : SessionHandle) : IO Tls.ShutdownOutcome

@[extern "sctls_srv_selected_alpn"]
private opaque sctlsSrvSelectedAlpn (handle : SessionHandle) : IO (Option String)

@[extern "sctls_srv_peer_subject"]
private opaque sctlsSrvPeerSubject (handle : SessionHandle) : IO (Option String)

@[extern "sctls_srv_failure"]
private opaque sctlsSrvFailure (handle : SessionHandle) : IO (Option Error)

@[extern "sctls_srv_free"]
private opaque sctlsSrvFree (handle : SessionHandle) : IO Unit

/-! ## The context

A context value is only a command dispatcher. The native handle and whether `free` released it live in
a private `IO.Ref` the dispatcher closes over, so eliminating a context exposes the dispatcher and
nothing else: no `USize` handle and no mutable cell are reachable from a context value. -/

private structure ContextState where
  handle : ContextHandle
  released : Bool

private inductive ContextOp where
  | newSession
  | free

private inductive ContextCommand : ContextOp → Type where
  | newSession : ContextCommand .newSession
  | free : ContextCommand .free

private inductive ContextResponse : ContextOp → Type where
  | session (result : Except Error SessionHandle) : ContextResponse .newSession
  | freed : ContextResponse .free

/-- A validated, immutable server context. The constructor is private, so `Context.new` is the only
way to obtain one, and the only field is the private command dispatcher, which closes over the native
state. `Context.free` is idempotent. -/
structure Context where private mk ::
  private step : (op : ContextOp) → ContextCommand op → IO (ContextResponse op)

private def contextStep (cell : IO.Ref ContextState) :
    (op : ContextOp) → ContextCommand op → IO (ContextResponse op)
  | _, .newSession => do
    let state ← cell.get
    if state.released then
      throw <| IO.userError "Tls.Server.Session.new: the context was already freed"
    else
      pure (.session (← sctlsSrvNew state.handle))
  | _, .free => do
    let state ← cell.get
    unless state.released do
      cell.set { state with released := true }
      sctlsSrvCtxFree state.handle
    pure .freed

/-- Report a configuration shape or text refusal before any native call: a path carrying an embedded
NUL cannot reach the C-string entry points without being truncated. -/
private def hasNul (value : String) : Bool :=
  value.any (fun character => character == '\x00')

/-- Encode the server ALPN list for the bridge as a comma-separated string. -/
private def alpnCsv (entries : Array String) : String :=
  Array.foldl (fun csv entry => if csv.isEmpty then entry else csv ++ "," ++ entry) "" entries

/-- The native ALPN policy tag: `allowNone = 0`, `require = 1`. -/
private def alpnPolicyTag : AlpnPolicy → UInt8
  | .allowNone => 0
  | .require => 1

namespace Context

/-- Create a validated server context. Shape and text checks run first and refuse as
`.refused .setup none`: an empty or NUL-containing server certificate or key path, an empty or
NUL-containing CA path, a CA path supplied while `requireClientCert` is false, an ALPN entry that is
empty, comma-containing, NUL-containing, or longer than 255 UTF-8 bytes, and an empty ALPN list under
`.require`. The native entry repeats those shape/text checks, then allocates `SSL_CTX`, sets the TLS
1.3 version bounds, verify mode, and context options, loads the certificate, the private key and
key/certificate match, the trust store only when client-certificate verification is required, and the
ALPN wire preference list, allocates the alert-state index and context wrapper, and installs the
info, ALPN-select, and ClientHello callbacks. A failure while allocating any of those objects or the
ALPN wire buffer is `.refused .allocation none` and can therefore be reported before an input-load
refusal; a failure setting the TLS 1.3 version bounds is `.refused .setup none`; every refusal
happens before any handshake byte can exist. -/
def new (cfg : Config) : IO (Except Error Context) := do
  if cfg.serverCertFile.isEmpty || hasNul cfg.serverCertFile
      || cfg.serverKeyFile.isEmpty || hasNul cfg.serverKeyFile then
    pure (.error (.refused .setup none))
  else if match cfg.caFile with
          | some path => path.isEmpty || hasNul path || !cfg.requireClientCert
          | none => false then
    pure (.error (.refused .setup none))
  else if cfg.alpn.any (fun entry =>
      entry.isEmpty || entry.contains ',' || hasNul entry || entry.toUTF8.size > 255) then
    pure (.error (.refused .setup none))
  else if cfg.alpn.isEmpty && cfg.alpnPolicy == .require then
    pure (.error (.refused .setup none))
  else
    match ← sctlsSrvCtxNew cfg.serverCertFile cfg.serverKeyFile cfg.caFile
        cfg.requireClientCert (alpnCsv cfg.alpn) (alpnPolicyTag cfg.alpnPolicy) with
    | .error error => pure (.error error)
    | .ok handle =>
      let cell ← IO.mkRef ({ handle := handle, released := false } : ContextState)
      pure (.ok { step := contextStep cell })

/-- Release this caller's context reference. Idempotent: a second call does nothing. Live sessions keep
their own reference and remain usable; a session never reaches the released handle. -/
def free (ctx : Context) : IO Unit := do
  match ← ctx.step .free .free with
  | .freed => pure ()

end Context

/-! ## The session

A session value is only a command dispatcher. The native state lives in a private `IO.Ref` that the
dispatcher closes over, so eliminating a session exposes the dispatcher and nothing else: no `USize`
handle and no mutable cell are reachable from a session value. -/

private structure SessionState where
  handle : SessionHandle
  released : Bool
  writeClosed : Bool

private inductive Op where
  | handshake
  | feed
  | inputEof
  | read
  | failure
  | write
  | takeOutput
  | selectedAlpn
  | shutdown
  | peerSubject
  | free

private inductive Command : Op → Type where
  | handshake : Command .handshake
  | feed (ciphertext : ByteArray) : Command .feed
  | inputEof : Command .inputEof
  | read (max : Nat) : Command .read
  | failure : Command .failure
  | write (plaintext : ByteArray) (offset : USize) : Command .write
  | takeOutput : Command .takeOutput
  | selectedAlpn : Command .selectedAlpn
  | shutdown : Command .shutdown
  | peerSubject : Command .peerSubject
  | free : Command .free

private inductive Response : Op → Type where
  | handshaked (result : Except Error Tls.HandshakeStep) : Response .handshake
  | fed (result : Except Error Unit) : Response .feed
  | inputEnded : Response .inputEof
  | read (result : Except Error Tls.ReadOutcome) : Response .read
  | failure (error : Option Error) : Response .failure
  | wrote (result : Except Error Tls.WriteOutcome) : Response .write
  | output (bytes : ByteArray) : Response .takeOutput
  | alpn (protocol : Option String) : Response .selectedAlpn
  | shutDown (outcome : Tls.ShutdownOutcome) : Response .shutdown
  | subject (name : Option String) : Response .peerSubject
  | freed : Response .free

/-- One per-connection server record session. The constructor is private, so `Session.new` is the only
way to obtain one, and the only field is the private command dispatcher, which closes over the native
state. `Session.free` is the sole and idempotent release. -/
structure Session where private mk ::
  private step : (op : Op) → Command op → IO (Response op)

namespace Session

/-- The largest plaintext chunk one read asks the bridge for. This is the bridge's own limit, applied
here so a `Nat` larger than a machine word cannot wrap into a short request. -/
private def readLimit : Nat := 1024 * 1024

/-- Refuse a released session with the operation-naming error, or return its state. -/
private def guardReleased (cell : IO.Ref SessionState) (operation : String) : IO SessionState := do
  let state ← cell.get
  if state.released then
    throw <| IO.userError s!"Tls.Server.{operation}: the session was already freed"
  else
    pure state

/-- The native handle for an operation that may reach the bridge, after the release check. -/
private def guardHandle (cell : IO.Ref SessionState) (operation : String) : IO SessionHandle := do
  let state ← guardReleased cell operation
  pure state.handle

/-- Release the native session. Idempotent: a released state is left alone, so a second call does
nothing and never reaches the handle again. -/
private def release (cell : IO.Ref SessionState) : IO Unit := do
  let state ← cell.get
  if state.released then
    pure ()
  else do
    cell.set { state with released := true }
    sctlsSrvFree state.handle

/-- The one dispatcher a session carries: run a command against the captured native state. A command
that acts on the bridge reads the state through the release checks first, so a freed session is refused
before any native call. The first `shutdown` call closes the write half regardless of its outcome, and a
later `write` is refused in Lean without reaching the bridge. -/
private def stepOf (cell : IO.Ref SessionState) :
    (op : Op) → Command op → IO (Response op)
  | _, .handshake => do
    let handle ← guardHandle cell "handshake"
    let result ← sctlsSrvHandshake handle
    pure (.handshaked result)
  | _, .feed ciphertext => do
    let handle ← guardHandle cell "feed"
    let result ← sctlsSrvFeed handle ciphertext
    pure (.fed result)
  | _, .inputEof => do
    let handle ← guardHandle cell "inputEof"
    sctlsSrvInputEof handle
    pure .inputEnded
  | _, .read max => do
    let handle ← guardHandle cell "read"
    let size := if max < readLimit then max else readLimit
    let result ← sctlsSrvRead handle (USize.ofNat size)
    pure (.read result)
  | _, .failure => do
    let handle ← guardHandle cell "failure?"
    let error ← sctlsSrvFailure handle
    pure (.failure error)
  | _, .write plaintext offset => do
    let state ← guardReleased cell "write"
    if state.writeClosed then
      pure (.wrote (.error .writeAfterShutdown))
    else
      let result ← sctlsSrvWrite state.handle plaintext offset
      pure (.wrote result)
  | _, .takeOutput => do
    let handle ← guardHandle cell "takeOutput"
    let bytes ← sctlsSrvTakeOutput handle
    pure (.output bytes)
  | _, .selectedAlpn => do
    let handle ← guardHandle cell "selectedAlpn"
    let protocol ← sctlsSrvSelectedAlpn handle
    pure (.alpn protocol)
  | _, .shutdown => do
    let state ← guardReleased cell "shutdown"
    cell.set { state with writeClosed := true }
    let outcome ← sctlsSrvShutdown state.handle
    pure (.shutDown outcome)
  | _, .peerSubject => do
    let handle ← guardHandle cell "peerSubject?"
    let name ← sctlsSrvPeerSubject handle
    pure (.subject name)
  | _, .free => do
    release cell
    pure .freed

/-- Open a session over `ctx`. It allocates the native accept-state session and produces no handshake
byte, queues no output, and performs no I/O. Its only failures are an allocation refusal, returned as
`.error (.refused .allocation none)`, or a freed context, which throws an `IO.Error` naming
`Tls.Server.Session.new` and the release. -/
def new (ctx : Context) : IO (Except Error Session) := do
  match ← ctx.step .newSession .newSession with
  | .session (.error error) => pure (.error error)
  | .session (.ok handle) =>
    let cell ← IO.mkRef ({ handle := handle, released := false, writeClosed := false } : SessionState)
    pure (.ok { step := stepOf cell })

/-- One handshake step. The caller drains `takeOutput` after every call and feeds received ciphertext
between calls. `complete` is reported only after OpenSSL accepted the server handshake, the configured
ALPN policy passed, and any required client-certificate verification passed; it does not mean queued
output is empty. A completed session reports `complete` again without producing bytes. -/
def handshake (s : Session) : IO (Except Error Tls.HandshakeStep) := do
  match ← s.step .handshake .handshake with
  | .handshaked result => pure result

/-- Hand received ciphertext to the session, in transport order. Every byte the caller receives goes
here before `handshake` or `read` is called again. -/
def feed (s : Session) (ciphertext : ByteArray) : IO (Except Error Unit) := do
  match ← s.step .feed (.feed ciphertext) with
  | .fed result => pure result

/-- Report that the transport has ended, once, after every received byte has been fed. Without it an
idle session would wait for input forever; with it, `read` accepts the peer's `close_notify` as `eof`
and refuses a stream that ended without one as `truncated`. Setting the end is idempotent and cannot
fail. -/
def inputEof (s : Session) : IO Unit := do
  match ← s.step .inputEof .inputEof with
  | .inputEnded => pure ()

/-- Ciphertext the session wants sent, in order, as one array. Call it repeatedly until it returns an
empty array: one call may not be everything the session has queued, and draining after every other call
keeps the session from waiting on bytes the caller never sends. -/
def takeOutput (s : Session) : IO ByteArray := do
  match ← s.step .takeOutput .takeOutput with
  | .output bytes => pure bytes

/-- Read up to `max` bytes of plaintext without blocking. `max` is clamped to 1 MiB before the native
call; `max = 0` reports `wantRead` without consuming input. `data` carries the bytes, `eof` is the peer's
`close_notify` and nothing else, and `wantRead`/`wantWrite` mean the caller must feed ciphertext or send
output before reading again. A stream that ended without `close_notify` is `.refused .truncated alert`. -/
def read (s : Session) (max : Nat) : IO (Except Error Tls.ReadOutcome) := do
  match ← s.step .read (.read max) with
  | .read result => pure result

/-- Encrypt `plaintext` from `offset` without blocking and report how many leading bytes the session
accepted. A short `written count` is normal: the caller advances `offset` by that count and retries with
the same array, which is not copied. `written 0` means the offset is already at the array's end. Once
`shutdown` has been called, every write returns `.error .writeAfterShutdown`, including at an end offset.
The default offset is zero. -/
def write (s : Session) (plaintext : ByteArray) (offset : USize := 0) :
    IO (Except Error Tls.WriteOutcome) := do
  match ← s.step .write (.write plaintext offset) with
  | .wrote result => pure result

/-- Start this side's close. `queued` means the `close_notify` is in `takeOutput` and must be sent;
`wantRead`/`wantWrite` mean no alert was queued by that call and the same call may be retried after that
direction moves; `refused` means no `close_notify` was produced, so the close is abrupt. The first call
closes the write half regardless of its outcome; reads, `takeOutput`, `feed`, and retried `shutdown`
calls continue to work. -/
def shutdown (s : Session) : IO Tls.ShutdownOutcome := do
  match ← s.step .shutdown .shutdown with
  | .shutDown outcome => pure outcome

/-- The protocol selected for a completed handshake, or `none` before completion, after a refusal, when
`.allowNone` accepted a client that offered no ALPN extension, or when nothing was selected. Only a valid
UTF-8 selection equal to one configured entry is reported. -/
def selectedAlpn (s : Session) : IO (Option String) := do
  match ← s.step .selectedAlpn .selectedAlpn with
  | .alpn protocol => pure protocol

/-- Observe a terminal TLS refusal without consuming input. It returns `some error` only for a fatal
alert the peer stated, carrying the typed refusal the following `read` replays; the alert field is the
peer's fatal alert description. It returns `none` for buffered plaintext (which stays readable), an idle
session, an orderly peer close, an abrupt end, a malformed record, or an incoming KeyUpdate. The
following `read` reports the same typed refusal stored by the peek. -/
def failure? (s : Session) : IO (Option Error) := do
  match ← s.step .failure .failure with
  | .failure error => pure error

/-- The verified client subject after a completed handshake that verified a client certificate, rendered
in RFC 2253 UTF-8 form, or `none` before completion, without `requireClientCert`, or when no certificate
was verified. An unverified certificate or subject is never exposed. -/
def peerSubject? (s : Session) : IO (Option String) := do
  match ← s.step .peerSubject .peerSubject with
  | .subject name => pure name

/-- Release the native session. Idempotent: a second call does nothing. Calls after it fail with an
`IO.Error` naming the operation, so the released handle is never reached. -/
def free (s : Session) : IO Unit := do
  match ← s.step .free .free with
  | .freed => pure ()

end Session

end Tls.Server
