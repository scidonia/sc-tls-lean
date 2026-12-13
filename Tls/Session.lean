module

public import Tls.Config

/-!
The runtime-free TLS session: one handle over the OpenSSL bridge in `c/openssl.c`.

A session owns no transport. The caller keeps its socket and moves bytes through the handle: `feed`
hands received ciphertext to the session, `takeOutput` returns ciphertext the session wants sent,
and `read`/`write` move plaintext. Nothing here opens, reads, or writes a socket, waits on one, or
calls back into Lean, so a single-threaded carrier, a thread-pool executor, and plain blocking `IO`
can all drive the same session. The library imports no concurrency runtime.

A caller serialises every call on one session and drives one direction at a time; the native
handle is not thread-safe and is not shared. `free` is the only release, and it may be called more
than once; `Session.abandon` ends a session without releasing it, so the caller still calls `free`
afterward. A call on a session that has been freed fails with an `IO.Error` naming the operation
instead of reaching the released native handle.

## Driving a session

Every call that can make progress is non-blocking: it reports what the session needs next instead
of waiting. A caller loop performs one call, sends whatever `takeOutput` returned, and only then
waits for the peer.

* Advance the handshake with `Session.handshake`. After *every* call, including `complete`, call
  `Session.takeOutput` repeatedly until it returns an empty array. A completing handshake queues
  the client's `Finished` flight, and a `wantOutput` call must be drained before the session is
  called again.
* `wantInput` means the handshake cannot advance until received ciphertext is passed to
  `Session.feed`; `wantOutput` means it cannot advance until the ciphertext `takeOutput` returned
  has been sent.
* Once the handshake has completed, `read` and `write` report `wantRead`/`wantWrite` the same way:
  feed the ciphertext that arrived, or send the ciphertext that was taken, and retry the call.
* A TLS 1.3 peer with post-handshake authentication enabled may ask for a client identity after the
  handshake, and `read` both processes that request and queues the session's answer. Call
  `Session.takeOutput` after every `read`, including one that reports `wantRead`, before waiting for
  the peer. A session opened without a client identity reports the peer's refusal as
  `clientIdentityRequired` from `read`, not as a handshake refusal.
* `Session.inputEof` tells the session that the transport ended. Call it once, after every received
  byte has been fed. Only then can `read` tell the peer's `close_notify` from a stream that stopped
  mid-way.
* `Session.shutdown` starts this side's close. `queued` means the client's `close_notify` is in
  `takeOutput` and must be sent; the peer's answering `close_notify` then reads as `eof`.
  `wantRead`/`wantWrite` mean no alert was queued yet and the same call may be retried after that
  direction moves. `refused` means the session produced no `close_notify` — the handshake has not
  completed, or OpenSSL was in the middle of another operation — so the peer sees an abrupt end and
  the caller must not report a clean close.
* `Session.abandon` gives up a session whose send is in flight. It is terminal: no further protocol
  call reaches the bridge, `takeOutput` returns no ciphertext, `write` fails with an `IO.Error`
  naming the operation, and `shutdown` reports `refused` without queuing an alert, so the caller
  records an abrupt close. Abandon does not release the native handle; the caller must still call
  `free`, which remains the sole and idempotent release.
* OpenSSL cannot cancel or rewind a record it has already encrypted. Dropping encrypted output that
  was never sent advances the sender's TLS sequence, so the peer cannot parse a later
  `close_notify`; no clean close is possible from an abandoned send.
* A session at rest queues its `close_notify` even after a caller stopped writing between records.
  A write that reported a want and was never retried has left OpenSSL's retry contract; `shutdown`
  still reports what it actually queued rather than inventing an alert. A transport that has already
  lost part of a record cannot be repaired by any later alert.
-/

public section

namespace Tls

/-- The native session pointer, carried as a `USize`. It is produced only by `sctlsNew` and
released only by `sctlsFree`. -/
private abbrev Handle := USize

/-- One handshake step. `complete` means this client's side of the handshake finished and the
configured peer verification passed; it does not mean the peer accepted this client's identity, and a
strict TLS 1.3 peer may still refuse a session without one with `certificate_required` after the
client's Finished. `wantInput` means more ciphertext must be fed before the handshake can advance;
`wantOutput` means `takeOutput` has ciphertext that must be sent before it can advance. Neither want
is an error, and the session reports no synthetic one for them. -/
inductive HandshakeStep where
  | complete
  | wantInput
  | wantOutput
  deriving BEq, Repr

/-- One read outcome. `data` is plaintext. `eof` is the peer's `close_notify` and never any other
end of the transport, because a stream that ended without one is reported as `truncated`.
`wantRead`/`wantWrite` mean the caller must feed ciphertext or send the ciphertext `takeOutput`
returned before reading again. -/
inductive ReadOutcome where
  | data (bytes : ByteArray)
  | eof
  | wantRead
  | wantWrite

/-- One write outcome. `written count` accepts the leading `count` bytes of the offered buffer and
is zero when the offset is already at its end; a short count is normal, not an error.
`wantRead`/`wantWrite` mean the write cannot accept more until the caller feeds ciphertext or
sends the ciphertext `takeOutput` returned. -/
inductive WriteOutcome where
  | written (bytes : USize)
  | wantRead
  | wantWrite

/-- What starting a close actually produced. `queued` means this side's `close_notify` is in the
session's output and must be sent with `takeOutput`. `wantRead`/`wantWrite` mean no alert was
queued by that call; the same call may be retried once the named direction moves. `refused` means
the session produced no `close_notify` — for example a shutdown before the handshake completed, or
one attempted while OpenSSL is in the middle of another operation — so the close is abrupt and not
clean. A want is never reported as success: only a queued alert can be sent. -/
inductive ShutdownOutcome where
  | queued
  | wantRead
  | wantWrite
  | refused
  deriving BEq, Repr

/-- The operations a session supports. A command and its response are both indexed by this value,
so a response is always the one its command asked for. -/
inductive Op where
  | handshake
  | feed
  | inputEof
  | read
  | failure
  | write
  | takeOutput
  | negotiatedAlpn
  | shutdown
  | abandon
  | free

/-- One operation a caller can ask a session to perform. Every carried value is a caller-visible
argument: a ciphertext, a plaintext, a byte offset, or a read bound. The `USize` in `write` is an
offset into the caller's buffer, never the native handle. -/
inductive Command : Op → Type where
  | handshake : Command .handshake
  | feed (ciphertext : ByteArray) : Command .feed
  | inputEof : Command .inputEof
  | read (max : Nat) : Command .read
  | failure : Command .failure
  | write (plaintext : ByteArray) (offset : USize) : Command .write
  | takeOutput : Command .takeOutput
  | negotiatedAlpn : Command .negotiatedAlpn
  | shutdown : Command .shutdown
  | abandon : Command .abandon
  | free : Command .free

/-- The result of one operation, indexed by that operation so the response cannot be paired with
the wrong command. A response carries only caller-visible data: plaintext, ciphertext, a protocol
name, or an outcome. The `USize` inside a write outcome is an accepted byte count, never the
native handle. -/
inductive Response : Op → Type where
  | handshaked (step : HandshakeStep) : Response .handshake
  | fed : Response .feed
  | inputEnded : Response .inputEof
  | read (outcome : ReadOutcome) : Response .read
  | failure (error : Option Error) : Response .failure
  | wrote (outcome : WriteOutcome) : Response .write
  | output (bytes : ByteArray) : Response .takeOutput
  | alpn (protocol : Option String) : Response .negotiatedAlpn
  | shutDown (outcome : ShutdownOutcome) : Response .shutdown
  | abandoned : Response .abandon
  | freed : Response .free

/-! ## The bridge interface

Each native entry point returns the result the bridge built, whose constructor tags match `Error`,
`HandshakeStep`, `ReadOutcome`, `WriteOutcome`, and `ShutdownOutcome` in the order `c/openssl.c`
documents. The arguments the bridge borrows are marked `@&`, as the C declarations are borrowed. -/

@[extern "sctls_new"]
private opaque sctlsNew (host : @& String) (caFile : @& Option String)
    (clientCertFile : @& Option String) (clientKeyFile : @& Option String) (alpnCsv : @& String)
    (postHandshakeAuth : Bool) :
    IO (Except Error Handle)

@[extern "sctls_handshake"]
private opaque sctlsHandshake (handle : Handle) : IO (Except Error HandshakeStep)

@[extern "sctls_feed"]
private opaque sctlsFeed (handle : Handle) (ciphertext : @& ByteArray) :
    IO (Except Error Unit)

@[extern "sctls_input_eof"]
private opaque sctlsInputEof (handle : Handle) : IO Unit

@[extern "sctls_take_output"]
private opaque sctlsTakeOutput (handle : Handle) : IO ByteArray

@[extern "sctls_read"]
private opaque sctlsRead (handle : Handle) (max : USize) : IO (Except Error ReadOutcome)

@[extern "sctls_failure"]
private opaque sctlsFailure (handle : Handle) : IO (Option Error)

@[extern "sctls_write"]
private opaque sctlsWrite (handle : Handle) (plaintext : @& ByteArray) (offset : USize) :
    IO (Except Error WriteOutcome)

@[extern "sctls_alpn_selected"]
private opaque sctlsAlpnSelected (handle : Handle) : IO (Option String)

@[extern "sctls_shutdown"]
private opaque sctlsShutdown (handle : Handle) : IO ShutdownOutcome

@[extern "sctls_free"]
private opaque sctlsFree (handle : Handle) : IO Unit

/-! ## The session

A session value is only a command dispatcher. The native state lives in a private `IO.Ref` that
the dispatcher closes over, so eliminating a session exposes the dispatcher and nothing else: no
`USize` handle and no mutable cell are reachable from a session value. -/

/-- The native session's state: the bridge pointer, whether `free` has released it, and whether
`abandon` has ended the session for good. The structure is private and only ever reachable through
the dispatcher's closure. -/
private structure State where
  handle : Handle
  released : Bool
  abandoned : Bool

/-- One TLS session. The constructor is private, so `Session.new` is the only way to obtain one,
and the only fields are the private command dispatcher, which closes over the native state, and a
private flag recording whether `Session.new` loaded a client identity. Eliminating a session exposes
that dispatcher — a function over the public `Command` and `Response` types — but never the pointer,
the mutable cell behind it, or the identity flag. `free` is the only release. -/
structure Session where private mk ::
  private step : (op : Op) → Command op → IO (Except Error (Response op))
  private identity : Bool

namespace Session

/-- The largest plaintext chunk one read asks the bridge for. This is the bridge's own limit,
applied here so a `Nat` larger than a machine word cannot wrap into a short (or zero) request. -/
private def readLimit : Nat := 1024 * 1024

/-- Refuse a released session with the existing operation-naming error, or return its state. This
is the release check shared by every terminal path, so a post-free call keeps the same refusal even
when the session was abandoned first. -/
private def guardReleased (cell : IO.Ref State) (operation : String) : IO State := do
  let state ← cell.get
  if state.released then
    throw <| IO.userError s!"Tls.Session.{operation}: the session was already freed"
  else
    pure state

/-- The native handle for an operation that may reach the bridge. It applies the release check
first, then refuses an abandoned session so no bridge-driving operation resumes after abandonment.
The caller contract is one caller per session, so the check and the native call that follows cannot
race. -/
private def guardHandle (cell : IO.Ref State) (operation : String) : IO Handle := do
  let state ← guardReleased cell operation
  if state.abandoned then
    throw <| IO.userError s!"Tls.Session.{operation}: the session was abandoned"
  else
    pure state.handle

/-- Release the native session. Idempotent: a released state is left alone, so a second call does
nothing and never reaches the pointer again. -/
private def release (cell : IO.Ref State) : IO Unit := do
  let state ← cell.get
  if state.released then
    pure ()
  else do
    cell.set { state with released := true }
    sctlsFree state.handle

/-- The one dispatcher a session carries: run a command against the captured native state. A
command that acts on the bridge reads the state through `guardHandle`, so a freed or abandoned
session is refused before any native call. An abandoned session that has not been freed answers
`takeOutput` and `shutdown` from the recorded state; `free` remains its native release. -/
private def stepOf (cell : IO.Ref State) :
    (op : Op) → Command op → IO (Except Error (Response op))
  | _, .handshake => do
    match ← sctlsHandshake (← guardHandle cell "handshake") with
    | .error error => pure (.error error)
    | .ok step => pure (.ok (.handshaked step))
  | _, .feed ciphertext => do
    match ← sctlsFeed (← guardHandle cell "feed") ciphertext with
    | .error error => pure (.error error)
    | .ok _ => pure (.ok .fed)
  | _, .inputEof => do
    sctlsInputEof (← guardHandle cell "inputEof")
    pure (.ok .inputEnded)
  | _, .read max => do
    let handle ← guardHandle cell "read"
    let size := if max < readLimit then max else readLimit
    match ← sctlsRead handle (USize.ofNat size) with
    | .error error => pure (.error error)
    | .ok outcome => pure (.ok (.read outcome))
  | _, .failure => do
    let state ← guardReleased cell "failure?"
    if state.abandoned then
      pure (.ok (.failure none))
    else
      pure (.ok (.failure (← sctlsFailure state.handle)))
  | _, .write plaintext offset => do
    match ← sctlsWrite (← guardHandle cell "write") plaintext offset with
    | .error error => pure (.error error)
    | .ok outcome => pure (.ok (.wrote outcome))
  | _, .takeOutput => do
    let state ← guardReleased cell "takeOutput"
    if state.abandoned then
      pure (.ok (.output .empty))
    else do
      let bytes ← sctlsTakeOutput state.handle
      pure (.ok (.output bytes))
  | _, .negotiatedAlpn => do
    let protocol ← sctlsAlpnSelected (← guardHandle cell "negotiatedAlpn")
    pure (.ok (.alpn protocol))
  | _, .shutdown => do
    let state ← guardReleased cell "shutdown"
    if state.abandoned then
      pure (.ok (.shutDown .refused))
    else do
      let outcome ← sctlsShutdown state.handle
      pure (.ok (.shutDown outcome))
  | _, .abandon => do
    let state ← guardReleased cell "abandon"
    unless state.abandoned do
      cell.set { state with abandoned := true }
    pure (.ok .abandoned)
  | _, .free => do
    release cell
    pure (.ok .freed)

/-- Report a refusal a command with no failure path cannot produce. The dispatcher carries the
session's refusal type uniformly, so these wrappers need the branch even though `stepOf` never
reaches it; it fails loudly rather than dropping a refusal. -/
private def unexpectedRefusal (operation : String) (error : Error) : IO α :=
  throw <| IO.userError s!"Tls.Session.{operation}: unexpected refusal {reprStr error}"

/-- Open a session for `cfg`. The client identity is checked as a pair first: supplying exactly one
of `clientCertFile` and `clientKeyFile` is refused as `setup` before any native state is allocated.
The ALPN offer is then encoded, so an entry the bridge's comma-separated form cannot carry is
likewise refused as `setup` before that call. Supplying both identity paths hands the two PEM paths
to the bridge, which loads and checks them before the handshake. `postHandshakeAuth` is handed to the
bridge as well, which asks OpenSSL to advertise the TLS 1.3 extension before any handshake call. The
remaining refusals are the bridge's own: a `caFile` path where no file exists is `setup`, an existing
file that cannot be loaded is `caFile`, a host with no `caFile`, no certificate from the effective
trust file (`SSL_CERT_FILE` when honored, else the compiled-in file) or from the distribution
bundles consulted when neither trust override is in effect (both unset, or ignored for an elevated
process), and no existing effective trust directory has no anchor and is likewise `setup`, an
allocation failure while probing the trust directories for an entry is `allocation`, an empty host is
`setup`, and a value carrying an embedded NUL is `setup` because the C entry points cannot represent
it without truncating it. A client certificate or key that cannot be loaded is `clientCertificate`
or `clientKey`, and a key that does not match its certificate is `clientKeyCheck`. -/
def new (cfg : Config) : IO (Except Error Session) := do
  if cfg.clientCertFile.isSome != cfg.clientKeyFile.isSome then
    pure (.error .setup)
  else
    match cfg.alpnCsv with
    | .error error => pure (.error error)
    | .ok alpnCsv =>
      match ← sctlsNew cfg.host cfg.caFile cfg.clientCertFile cfg.clientKeyFile alpnCsv
        cfg.postHandshakeAuth with
      | .error error => pure (.error error)
      | .ok handle =>
        let cell ← IO.mkRef ({ handle := handle, released := false, abandoned := false } : State)
        pure (.ok { step := stepOf cell, identity := cfg.clientCertFile.isSome })

/-- Whether this session carried a client identity. It is `true` only for a session that
`Session.new` created with the complete certificate/key pair, and `false` for one created with
neither path. -/
def hasIdentity (s : Session) : IO Bool :=
  pure s.identity

/-- One handshake step. The caller drives it in a loop, draining `takeOutput` after every call and
feeding received ciphertext between calls. `complete` means this client's local handshake completed
and the configured peer verification passed; it does not mean the peer accepted this client's
identity, and a strict TLS 1.3 peer may still send `certificate_required` after the client's
Finished. It is not the only step that queues output, hence the drain on every step. -/
def handshake (s : Session) : IO (Except Error HandshakeStep) := do
  match ← s.step .handshake .handshake with
  | .error error => pure (.error error)
  | .ok (.handshaked step) => pure (.ok step)

/-- Hand received ciphertext to the session, in transport order. Every byte the caller receives
goes here before `handshake` or `read` is called again. -/
def feed (s : Session) (ciphertext : ByteArray) : IO (Except Error Unit) := do
  match ← s.step .feed (.feed ciphertext) with
  | .error error => pure (.error error)
  | .ok .fed => pure (.ok ())

/-- Report that the transport has ended, once, after every received byte has been fed. Without it
an idle session would wait for input forever; with it, `read` accepts the peer's `close_notify` as
`eof` and refuses a stream that ended without one as `truncated`. Setting the end is idempotent
and cannot fail. -/
def inputEof (s : Session) : IO Unit := do
  match ← s.step .inputEof .inputEof with
  | .ok .inputEnded => pure ()
  | .error error => unexpectedRefusal "inputEof" error

/-- Read up to `max` bytes of plaintext without blocking. `data` carries the bytes, `eof` is the
peer's `close_notify` and nothing else, and `wantRead`/`wantWrite` mean the caller must feed
ciphertext or send output before reading again. A want is progress, not an error, so it is never
reported as a synthetic `Error`. A `max` of zero asks for nothing and reports `wantRead`.

A session opened with `postHandshakeAuth` may receive a TLS 1.3 CertificateRequest on this path,
after the handshake: a configured client identity is presented, and the answer is queued as output.
The caller must therefore drain `takeOutput` after every `read`, including one that reports
`wantRead`, before waiting for the peer. A session without a configured identity reports the peer's
`certificate_required` alert as `.clientIdentityRequired` here rather than as a handshake refusal. -/
def read (s : Session) (max : Nat) : IO (Except Error ReadOutcome) := do
  match ← s.step .read (.read max) with
  | .error error => pure (.error error)
  | .ok (.read outcome) => pure (.ok outcome)

/-- Observe a terminal TLS refusal without consuming input. The session processes the input already
handed to `feed`, and any plaintext it finds stays readable by a later `read`. It returns `some error`
only when the peer stated a fatal alert, carrying the `Error` the read path assigns: a TLS 1.3
`certificate_required` alert is `.clientIdentityRequired` and any other fatal alert is `.record`. It
records the classification so a following `read` reports the same typed refusal. It returns `none` for
buffered plaintext, for an idle session that wants more input, and for a terminal failure the peer did
not state as an alert — a malformed record or an unexpected end — which a later `read` still reports as
`.record` or `.truncated`, and for an orderly peer close, which `read` still reports as `eof`. An
abandoned session reports `none`; a released session throws an `IO.Error` naming `Tls.Session.failure?`. -/
def failure? (s : Session) : IO (Option Error) := do
  match ← s.step .failure .failure with
  | .ok (.failure error) => pure error
  | .error error => unexpectedRefusal "failure?" error

/-- Encrypt `plaintext` from `offset` without blocking, and report how many leading bytes the
session accepted. A partial `written count` is normal: the caller advances `offset` by that count
and retries with the same array, which is not copied. `written 0` means the offset is already at
the array's end, so the whole buffer has been handed over. `wantRead`/`wantWrite` mean the write
cannot accept more until the caller feeds ciphertext or sends output. -/
def write (s : Session) (plaintext : ByteArray) (offset : USize) :
    IO (Except Error WriteOutcome) := do
  match ← s.step .write (.write plaintext offset) with
  | .error error => pure (.error error)
  | .ok (.wrote outcome) => pure (.ok outcome)

/-- Ciphertext the session wants sent, in order, as one array. Call it repeatedly until it returns
an empty array: one call may not be everything the session has queued, and draining after every
other call keeps the session from waiting on bytes the caller never sends. -/
def takeOutput (s : Session) : IO ByteArray := do
  match ← s.step .takeOutput .takeOutput with
  | .ok (.output bytes) => pure bytes
  | .error error => unexpectedRefusal "takeOutput" error

/-- The protocol the peer selected, or `none` when it selected nothing, including a peer that
ignored the ALPN extension. Only a selection the handshake accepted is reported. -/
def negotiatedAlpn (s : Session) : IO (Option String) := do
  match ← s.step .negotiatedAlpn .negotiatedAlpn with
  | .ok (.alpn protocol) => pure protocol
  | .error error => unexpectedRefusal "negotiatedAlpn" error

/-- Start this side's close. `queued` means the `close_notify` is in `takeOutput` and must be sent;
the caller then drains output and continues until `read` reports `eof`. `wantRead`/`wantWrite` mean
the alert was not queued by that call and the same call may be retried after that direction moves.
`refused` means the session produced no alert, so the close is abrupt: report that rather than a
clean close. -/
def shutdown (s : Session) : IO ShutdownOutcome := do
  match ← s.step .shutdown .shutdown with
  | .ok (.shutDown outcome) => pure outcome
  | .error error => unexpectedRefusal "shutdown" error

/-- Give up a session whose send is in flight. Abandon is terminal: no further protocol call reaches
the bridge, `takeOutput` reports no ciphertext, `write` fails with an `IO.Error` naming the
operation, and `shutdown` reports `refused` without queuing an alert, so the caller records an abrupt
close rather than a clean one. It does not release the native handle; the caller must still call
`free`, which remains the sole and idempotent release.

OpenSSL cannot cancel or rewind a record it has already encrypted. Dropping encrypted output that was
never sent advances the sender's TLS sequence, so the peer cannot parse a later `close_notify`; no
clean close is possible from an abandoned send. -/
def abandon (s : Session) : IO Unit := do
  match ← s.step .abandon .abandon with
  | .ok .abandoned => pure ()
  | .error error => unexpectedRefusal "abandon" error

/-- Release the native session. Idempotent: a second call does nothing. Calls after it fail with an
`IO.Error` naming the operation, so the released pointer is never reached. -/
def free (s : Session) : IO Unit := do
  match ← s.step .free .free with
  | .ok .freed => pure ()
  | .error error => unexpectedRefusal "free" error

end Session

end Tls
