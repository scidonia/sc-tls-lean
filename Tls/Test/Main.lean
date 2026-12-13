/-
  The TLS conformance suite: the native bridge and the public session.

  This module declares the Lean side of `c/openssl.c` and drives the bridge, and the public `Tls.Session` over
  it, against a local peer. The bridge under test owns no socket: it moves buffers through memory BIOs. This
  suite is the carrier, so it opens the transport itself with the socket client the toolchain provides and
  hands the ciphertext to the bridge. The driver starts
  the peer on `127.0.0.1:<port>` and passes that port as `--peer-port`; the suite connects there, sends the
  session's output, and feeds what it receives. A receive reports the bytes that have arrived, and it reports
  none once the peer has ended the transport, which is the only transport end the suite observes.

  The peer is always an OpenSSL fixture process the driver starts on loopback, with credentials generated for
  the run. The certificate identity the suite asks for is the DNS name `localhost`, which every peer case but
  `C3-name-match` verifies; that case verifies `wrong.example` against a certificate the trusted CA issued for
  it. The peer listens on the loopback address in every case. `C5`, `C6-validation`, and `C8` need no
  peer, and take no `--peer-port`.

  A `--case` invocation prints exactly one line on standard output, `<case> ok` or
  `<case> FAIL: <reason>`, and exits zero only when the case passed. A bare invocation runs
  `tests/suite/run.sh`, the full suite, and exits with its status. The cases are:

    C1            a trusted peer: the handshake completes, a write is accepted, plaintext is read, the
                  client's queued close_notify is sent, and the peer's answering close_notify ends the
                  stream cleanly
    C2            a same-name self-signed peer is refused as `untrustedCa`
    C2-trusted    the same self-signed peer, trusted as the client's CA, completes a verified exchange
    C3            a peer certificate for a different DNS name is refused as `hostnameMismatch`
    C3-name-match the same peer certificate, verified as `wrong.example`, completes a verified exchange
    C4            a peer that speaks only TLS 1.0 is refused as `protocolVersion`
    C4-compatible a peer capped at TLS 1.2 with the same credentials completes a verified exchange
    C5            a readable CA file is accepted; a path where no file exists is refused as `setup`, and an
                  existing unreadable file is refused as `caFile`, both before any handshake. The absent
                  path is `--ca-absent` when passed, otherwise the CA path with `.absent` appended
    C6-h2         a peer selecting `h2` reports `some "h2"` for the client's `h2,http/1.1` offer
    C6-none       a peer offering only `http/1.1` completes and reports none for the client's `h2` offer
    C6-validation the handshake's ALPN membership decision on wire offers and raw selections: only a selection
                  that is one well-formed UTF-8 token of a nonempty offer is accepted
    C7-close      a peer that sends plaintext and close_notify reads as plaintext then clean end
    C7-truncated  a peer that sends plaintext and drops the transport reads as plaintext then `truncated`
    C8            repeated create/use/free cycles, a `caFile` refusal for an unreadable CA file, and
                  `setup` refusals for a host, CA path, or ALPN list carrying an embedded NUL
    S6-stall      the public session completes a handshake against a silent echo peer and reports `wantRead`
    S7-write-order the public session accepts a partial write, resumes at the accepted count, and the peer's
                  echo matches the exact plaintext payload in order
    S9-session    the public session negotiates ALPN, reads `wantRead`, accepts a positive short write and
                  resumes it, reads the exact ordered echo, shuts down to a clean `eof`, releases with
                  `free`, and refuses a call after release
    S10-close     the public session accepts a 1,000-byte prefix of the request, is closed at rest, reports
                  `queued`, and the peer accepts the close_notify after echoing exactly that prefix
    S10-refused   a session whose handshake never started reports `refused` from shutdown and queues no output,
                  so an abrupt close is reported rather than a clean one
    S11-incomplete-pair
                  a one-sided identity configuration is refused as `setup`, while the no-identity and complete-pair
                  controls both create a session
    S11-cert-load a present nonempty malformed client certificate is refused as `clientCertificate`, while the
                  valid pair control creates a session
    S11-key-load  a present nonempty malformed client private key is refused as `clientKey`, while the valid
                  control creates a session
    S11-identity-status
                  `hasIdentity` reports `false` for a session created without identity and `true` for one created
                  with the complete pair
    S11-key-check a valid certificate paired with a different valid key is refused as `clientKeyCheck`, its
                  loopback connection carries zero raw bytes, and a matching-pair control's connection carries
                  a positive byte count through the same detector
    S11-mtls      a strict TLS 1.3 peer observes the subject of the exact configured client certificate; a
                  no-identity session's client-side handshake reports `.complete`, the strict peer then
                  refuses it with a `certificate_required` alert, an unpumped read only wants while that
                  alert is unfed, and the first terminal read after the wants are serviced is
                  `clientIdentityRequired`, while the valid-identity control does not; a TLS 1.2 strict peer
                  refuses the no-identity handshake as `handshake`
    S12-abandon   a session that accepted a short payload is abandoned with its queued ciphertext never sent:
                  no output remains, a later write fails naming `Tls.Session.write` and the abandonment,
                  `shutdown` reports `refused`, and the peer sees a truncated read with no received shutdown
    S13-alert     the client-side handshake reports `.complete` after the client's Finished, the strict TLS 1.3
                  peer then refuses the no-identity client with a `certificate_required` alert, and feeding that
                  alert without a read first reports the same clientIdentityRequired from `failure?` and the
                  following read
    S13-buffered  the peer's complete early response stays readable in order after the caller's transport write
                  fails, and `failure?` reports none
    S13-idle      an established idle session reports none from `failure?` and `wantRead` from the read
    S13-abort     a peer that ends without an alert or close_notify reports none from `failure?` and truncated
                  from the read
    S13-other-alert a TLS 1.2 peer answers a post-handshake ChangeCipherSpec with a fatal alert and `failure?`
                  reports the existing `record` mapping, which the read replays
    S13-record    a malformed record fed without a peer reports none from `failure?` and record from the read
    S13-released  `failure?` on a freed session fails with an error naming `Tls.Session.failure?`
    S13-abandoned `failure?` on an abandoned session reports none
    S14-after-data a peer that receives the exact request before requesting post-handshake authentication
                  verifies the subject of the exact configured client certificate
    S14-before-data a peer that requests post-handshake authentication before any application byte verifies
                  the same subject, and the client then reads back exactly the request it sent
    S14-no-identity an enabled client without an identity reports the peer's post-handshake refusal as
                  `clientIdentityRequired` from the first terminal read
    S14-opt-out   the default ClientHello omits the post-handshake extension and the peer's request API
                  reports `SSL_R_EXTENSION_NOT_RECEIVED`, while an enabled same-run control advertises the
                  extension, completes the request, and has its subject verified
    S15-env-file  with `SSL_CERT_FILE` naming the suite CA, a session with no `caFile` verifies the peer
    S15-env-dir   with `SSL_CERT_DIR` listing an absent directory and then a hashed directory holding the suite
                  CA, a session with no `caFile` verifies the peer
    S15-no-store  with `SSL_CERT_FILE` and `SSL_CERT_DIR` naming absent paths, a session with no `caFile` is
                  refused as `setup` before the handshake, while the same-run `--ca` control verifies the peer
    S15-unusable-store
                  the same refusal and control when both variables name an existing file that holds no
                  certificate and is no directory
    S16-fallback  with both store variables unset and the binary's compiled-in default file suppressed, a
                  session with no `caFile` verifies the loopback peer through the distribution bundle and
                  reads back the exact payload it sent

  Each peer-specific refusal is paired with an affirmative control that differs from it in exactly one input,
  inside the same driver run: `C2-trusted` for `C2` (only client trust changes), `C3-name-match` for `C3` (only
  the verified host name changes), and `C4-compatible` for `C4` (only the peer's maximum protocol changes).
  `C1` controls the remaining trust path, the readable CA in `C5` controls the unreadable and absent paths,
  `C6-none` is the same-run no-selection control for the ALPN offer, and one of `C7-close`/`C7-truncated`
  controls the other.

  The socket in this module belongs to the test only. It is `Std.Async.TCP`'s client, the socket the toolchain
  provides, used to move bytes between this process and the peer the driver starts. The bridge under test keeps
  its transport in memory BIOs, so the asynchronous client is the test carrier's. This module is outside the
  library target, whose import closure contains no `LeanIn` and no `Std.Async`; the peer exchange here is
  behavioral evidence for the session's protocol, not runtime-freedom evidence.

  The declarations below are the bridge's Lean interface; the constructor order in `c/openssl.c` matches them.
-/

import Std.Async.TCP
import Std.Async.Timer
import Tls.Session

/-! ## The bridge interface

The handle is an opaque native pointer carried as a `USize`. Each call is `IO` because it changes the session's
state. A handle is used by one caller at a time: calls on one handle are serialized, one direction at a time.
`caFile` names an optional certificate-authority file added to the platform trust store; a path where no file
exists is refused as `setup`, and a file that exists but cannot be read or loaded is refused as `caFile`, both
before the handshake. `clientCertFile` and `clientKeyFile` are optional PEM paths supplied together; the bridge
loads them and checks that the key matches the certificate before the handshake, refusing a failed load or a
mismatch with the corresponding typed error, while supplying only one is `setup`. `alpn` is a comma-separated
list of protocol identifiers offered for the session, used verbatim; the empty string offers no extension. The
entry points take C strings, so the suite treats a host, CA path, identity path, or ALPN list carrying an
embedded NUL byte as a configuration error the bridge must refuse as `setup` rather than silently truncate. -/

abbrev Session := USize

/-- Why the bridge refused a call. The order is the native tag order. -/
inductive BridgeError where
  | caFile
  | untrustedCa
  | hostnameMismatch
  | protocolVersion
  | truncated
  | record
  | allocation
  | setup
  | handshake
  | clientCertificate
  | clientKey
  | clientKeyCheck
  | clientIdentityRequired
  deriving BEq, Repr

/-- One handshake step: the local client's handshake is complete, though the peer may still refuse it with an
    alert, or it needs input, or it produced output to send. -/
inductive HandshakeStep where
  | complete
  | wantInput
  | wantOutput
  deriving BEq, Repr

/-- One read outcome: plaintext, the peer's close_notify, or a direction that must move first. -/
inductive ReadOutcome where
  | data (bytes : ByteArray)
  | eof
  | wantRead
  | wantWrite

/-- One write outcome: the accepted prefix length, or a direction that must move first. -/
inductive WriteOutcome where
  | written (bytes : USize)
  | wantRead
  | wantWrite

/-- One shutdown outcome: the close_notify is queued, a direction must move before it can be, or no alert
    will be produced. -/
inductive ShutdownOutcome where
  | queued
  | wantRead
  | wantWrite
  | refused
  deriving BEq, Repr

@[extern "sctls_new"]
opaque sctlsNew (host : @& String) (caFile : @& Option String)
  (clientCertFile : @& Option String) (clientKeyFile : @& Option String) (alpnCsv : @& String)
  (postHandshakeAuth : Bool) :
  IO (Except BridgeError Session)

@[extern "sctls_handshake"]
opaque sctlsHandshake (handle : Session) : IO (Except BridgeError HandshakeStep)

@[extern "sctls_feed"]
opaque sctlsFeed (handle : Session) (bytes : @& ByteArray) : IO (Except BridgeError Unit)

@[extern "sctls_input_eof"]
opaque sctlsInputEof (handle : Session) : IO Unit

@[extern "sctls_read"]
opaque sctlsRead (handle : Session) (max : USize) : IO (Except BridgeError ReadOutcome)

@[extern "sctls_write"]
opaque sctlsWrite (handle : Session) (bytes : @& ByteArray) (offset : USize) :
  IO (Except BridgeError WriteOutcome)

@[extern "sctls_take_output"]
opaque sctlsTakeOutput (handle : Session) : IO ByteArray

@[extern "sctls_alpn_selected"]
opaque sctlsAlpnSelected (handle : Session) : IO (Option String)

/-- The handshake's ALPN membership decision, probed without a session: `offeredWire` is the length-prefixed
    offer a session would send and `selected` is the peer's raw selection. The result is `.ok ()` exactly when
    the handshake would accept that selection, and `.error .handshake` otherwise. The native helper returns the
    decision directly, so the entry point is pure. -/
@[extern "sctls_validate_selected"]
opaque sctlsValidateSelected (offeredWire : @& ByteArray) (selected : @& ByteArray) :
  Except BridgeError Unit

@[extern "sctls_shutdown"]
opaque sctlsShutdown (handle : Session) : IO ShutdownOutcome

@[extern "sctls_free"]
opaque sctlsFree (handle : Session) : IO Unit

/-! ## Reading the bridge's results -/

def BridgeError.describe : BridgeError → String
  | .caFile => "caFile"
  | .untrustedCa => "untrustedCa"
  | .hostnameMismatch => "hostnameMismatch"
  | .protocolVersion => "protocolVersion"
  | .truncated => "truncated"
  | .record => "record"
  | .allocation => "allocation"
  | .setup => "setup"
  | .handshake => "handshake"
  | .clientCertificate => "clientCertificate"
  | .clientKey => "clientKey"
  | .clientKeyCheck => "clientKeyCheck"
  | .clientIdentityRequired => "clientIdentityRequired"

def describeOption : Option String → String
  | none => "none"
  | some value => s!"some {value}"

def ShutdownOutcome.describe : ShutdownOutcome → String
  | .queued => "queued"
  | .wantRead => "wantRead"
  | .wantWrite => "wantWrite"
  | .refused => "refused"

/-! ## The contract cases -/

/-- The one-line result of a case. -/
private structure CaseResult where
  ok : Bool
  detail : String

private def CaseResult.pass : CaseResult := { ok := true, detail := "" }

private def CaseResult.fail (detail : String) : CaseResult := { ok := false, detail := detail }

private structure Options where
  caseName : String := ""
  ca : Option String := none
  caUnreadable : Option String := none
  /-- A path where no CA file exists; `C5` derives `<ca>.absent` when this is not passed. -/
  caAbsent : Option String := none
  peerPort : Option String := none
  /-- The ALPN offer the driver passes for the client's session; the C6 cases configure exactly this value. -/
  clientAlpn : Option String := none
  /-- The generated client certificate and matching private key the identity cases configure. -/
  clientCert : Option String := none
  clientKey : Option String := none
  /-- A present, nonempty malformed certificate file, and one for a malformed private key. -/
  badCert : Option String := none
  badKey : Option String := none
  /-- A valid private key that does not match the generated client certificate. -/
  otherKey : Option String := none
  /-- The strict TLS 1.3 peer a no-identity session is refused by. -/
  peerPortNoIdentity : Option String := none
  /-- The strict TLS 1.2 peer a no-identity session is refused by. -/
  peerPortTls12 : Option String := none
  /-- The enabled-client peer the opt-out case's positive control connects to. -/
  peerPortPhaControl : Option String := none
  /-- The application payload the post-handshake cases send and the peer is configured to expect. -/
  expectedRequest : Option String := none
  /-- The complete early response the buffered-response peer was configured to send. -/
  bufferedResponse : Option String := none

/-- The peer identity the suite asks for unless a case names another; the fixture certificate must carry this
    DNS name. -/
private def fixtureHost : String := "localhost"

/-- The identity `C3-name-match` verifies, which is what the fixture certificate for the different-name peer
    carries. It differs from `C3` only here: `C3` still asks for `localhost`. -/
private def differentNameHost : String := "wrong.example"

/-- The largest plaintext chunk one bridge read asks for. -/
private def readChunk : USize := 16384

/-- The largest number of bytes one socket receive asks for. A receive reports what has arrived, so a whole
    handshake flight can be taken in one step. -/
private def socketChunk : UInt64 := 65536

/-- A bound on the steps one pump may take, so a session that keeps asking for progress without ever reaching a
    result fails the case instead of spinning. One step may consume a whole chunk of received bytes, so this
    counts pump iterations rather than transport bytes. -/
private def pumpFuel : Nat := 1048576

/-! ## The byte transport -/

/-- The two directions of the peer connection, plus the write-side end a byte-count detector needs so the peer
    can answer with what it observed. `recv` returns `none` once the peer has ended the transport. -/
private structure Peer where
  send : ByteArray → IO Unit
  recv : IO (Option ByteArray)
  shutdown : IO Unit

/-- How long one blocking step may wait for the peer before the case fails. A peer that accepts the
    connection and then goes silent must fail the case rather than hold it forever. -/
private def peerDeadline : Std.Time.Millisecond.Offset := 10000

/-- Wait for an asynchronous step, failing the case if it has not finished within the deadline. -/
private def withinDeadline (step : Std.Async.Async Unit) : IO Unit := do
  let attempt : Std.Async.Async (Option Unit) := do
    step
    pure (some ())
  let expiry : Std.Async.Async (Option Unit) := do
    Std.Async.sleep peerDeadline
    pure none
  match ← (Std.Async.Async.race attempt expiry).block with
  | some _ => pure ()
  | none => throw (IO.userError "the peer did not answer within the deadline")

/-- Receive up to the chunk bound, failing the case at the deadline instead of waiting forever. A receive
    reports the bytes that have arrived, and `none` once the peer has ended the transport. -/
private def receiveBounded (client : Std.Async.TCP.Socket.Client) : IO (Option ByteArray) := do
  let attempt : Std.Async.Async (Option (Option ByteArray)) := do
    let bytes ← Std.Async.TCP.Socket.Client.recv? client socketChunk
    pure (some bytes)
  let expiry : Std.Async.Async (Option (Option ByteArray)) := do
    Std.Async.sleep peerDeadline
    pure none
  match ← (Std.Async.Async.race attempt expiry).block with
  | some bytes => pure bytes
  | none => throw (IO.userError "the peer sent nothing before the deadline")

/-- Send one chunk, failing the case at the deadline rather than holding a blocked write forever. -/
private def sendBounded (client : Std.Async.TCP.Socket.Client) (bytes : ByteArray) : IO Unit := do
  let attempt : Std.Async.Async (Option Unit) := do
    Std.Async.TCP.Socket.Client.send client bytes
    pure (some ())
  let expiry : Std.Async.Async (Option Unit) := do
    Std.Async.sleep peerDeadline
    pure none
  match ← (Std.Async.Async.race attempt expiry).block with
  | some _ => pure ()
  | none => throw (IO.userError "the peer did not accept bytes before the deadline")

/-- Connect to the peer the driver started on explicit loopback. Every operation blocks until it has a result,
    so the pumps below stay sequential and read the session's results directly. -/
private def connectPeer (port : UInt16) : IO Peer := do
  let client ← Std.Async.TCP.Socket.Client.mk
  let addr : Std.Net.SocketAddress :=
    .v4 { addr := Std.Net.IPv4Addr.ofParts 127 0 0 1, port := port }
  withinDeadline (Std.Async.TCP.Socket.Client.connect client addr)
  return {
    send := fun bytes => do
      if !bytes.isEmpty then
        sendBounded client bytes
    recv := receiveBounded client
    shutdown := withinDeadline (Std.Async.TCP.Socket.Client.shutdown client)
  }

/-- Run `body` against the peer at `portText`. The connection stays open until the process exits or the body
    ends it; no shutdown is sent here. -/
private def withPeerPort (portText : Option String) (body : Peer → IO CaseResult) : IO CaseResult := do
  let some portText := portText
    | return .fail "this case needs a peer port"
  let some portNumber := portText.toNat?
    | return .fail s!"the peer port is not a number: {portText}"
  if portNumber > 65535 then
    return .fail s!"the peer port is out of range: {portText}"
  let port : UInt16 := UInt16.ofNat portNumber
  let peer ← connectPeer port
  body peer

/-- Run `body` against the peer the driver started on `--peer-port`. -/
private def withPeer (options : Options) (body : Peer → IO CaseResult) : IO CaseResult :=
  withPeerPort options.peerPort body

/-- Send every ciphertext chunk the session has produced, taking output until it reports none. A completing
    handshake leaves the client's last flight here, so this must run before the caller treats the handshake as
    established or reads plaintext. `fuel` bounds the chunks one drain may send, so a session that never reports
    an empty output fails the case instead of spinning. -/
private partial def drainOutput (session : Session) (peer : Peer) (fuel : Nat) : IO Unit := do
  if fuel = 0 then
    throw (IO.userError "the session kept producing ciphertext")
  let bytes ← sctlsTakeOutput session
  if bytes.isEmpty then
    pure ()
  else do
    peer.send bytes
    drainOutput session peer (fuel - 1)

/-! ## Pumping

Each pump drives one direction of the bridge until the session has something to report. The transport's end is
reported to the session once, after every received byte has been fed, which is what lets the session tell a
close_notify from a dropped connection. -/

private inductive HandshakeResult where
  | complete
  | refused (error : BridgeError)
  | stuck (reason : String)

private partial def pumpHandshake (session : Session) (peer : Peer) (inputEnded : Bool)
    (fuel : Nat) : IO HandshakeResult := do
  if fuel = 0 then
    return .stuck "the handshake did not complete"
  match ← sctlsHandshake session with
  | .error error => return .refused error
  | .ok .complete => do
      drainOutput session peer pumpFuel
      return .complete
  | .ok .wantOutput => do
      drainOutput session peer pumpFuel
      pumpHandshake session peer inputEnded (fuel - 1)
  | .ok .wantInput => do
      drainOutput session peer pumpFuel
      if inputEnded then
        return .stuck "the handshake wants input after the transport ended"
      match ← peer.recv with
      | some bytes =>
          match ← sctlsFeed session bytes with
          | .error error => return .refused error
          | .ok _ => pumpHandshake session peer inputEnded (fuel - 1)
      | none => do
          sctlsInputEof session
          pumpHandshake session peer true (fuel - 1)

/-- Encrypt `bytes` from `offset` on, draining and sending the ciphertext it produces. -/
private partial def writeAll (session : Session) (peer : Peer) (bytes : ByteArray)
    (offset : USize) (fuel : Nat) : IO (Except String Unit) := do
  if offset ≥ bytes.size.toUSize then
    return .ok ()
  if fuel = 0 then
    return .error "the write did not accept the buffer"
  match ← sctlsWrite session bytes offset with
  | .error error => return .error error.describe
  | .ok (.written count) => do
      drainOutput session peer pumpFuel
      if count = 0 then
        return .error "the write accepted no bytes"
      writeAll session peer bytes (offset + count) (fuel - 1)
  | .ok .wantWrite => do
      drainOutput session peer pumpFuel
      writeAll session peer bytes offset (fuel - 1)
  | .ok .wantRead => do
      drainOutput session peer pumpFuel
      match ← peer.recv with
      | some input =>
          match ← sctlsFeed session input with
          | .error error => return .error error.describe
          | .ok _ => writeAll session peer bytes offset (fuel - 1)
      | none => do
          sctlsInputEof session
          writeAll session peer bytes offset (fuel - 1)

private inductive ReadStop where
  /-- `stopAfterData` was set and plaintext arrived. -/
  | progress
  /-- The peer's close_notify ended the stream. -/
  | clean
  /-- The bridge refused the stream. -/
  | refused (error : BridgeError)
  /-- The suite could not make progress. -/
  | stuck (reason : String)

/-- Read until one of the two ends the case observes. With `stopAfterData` the first plaintext chunk ends the
    loop; otherwise the loop runs until the stream ends or the bridge refuses it. Returns the plaintext byte count
    seen. -/
private partial def readLoop (session : Session) (peer : Peer) (stopAfterData : Bool)
    (inputEnded : Bool) (received fuel : Nat) : IO (Nat × ReadStop) := do
  if fuel = 0 then
    return (received, .stuck "the read did not reach a result")
  match ← sctlsRead session readChunk with
  | .error error => return (received, .refused error)
  | .ok .eof => return (received, .clean)
  | .ok (.data bytes) => do
      drainOutput session peer pumpFuel
      let received := received + bytes.size
      if stopAfterData then
        return (received, .progress)
      readLoop session peer stopAfterData inputEnded received (fuel - 1)
  | .ok .wantWrite => do
      drainOutput session peer pumpFuel
      readLoop session peer stopAfterData inputEnded received (fuel - 1)
  | .ok .wantRead =>
      if inputEnded then
        return (received, .stuck "the read wants input after the transport ended")
      match ← peer.recv with
      | some bytes =>
          match ← sctlsFeed session bytes with
          | .error error => return (received, .refused error)
          | .ok _ => readLoop session peer stopAfterData inputEnded received (fuel - 1)
      | none => do
          sctlsInputEof session
          readLoop session peer stopAfterData true received (fuel - 1)

/-! ## Argument handling -/

private partial def parseOptions (args : List String) (options : Options) :
    Except String Options := do
  match args with
  | [] =>
      if options.caseName.isEmpty then
        throw "missing --case <name>"
      pure options
  | flag :: rest =>
      let (value, rest) ← match rest with
        | value :: rest => pure (value, rest)
        | [] => throw s!"{flag} needs a value"
      if flag == "--case" then
        parseOptions rest { options with caseName := value }
      else if flag == "--ca" then
        parseOptions rest { options with ca := some value }
      else if flag == "--ca-unreadable" then
        parseOptions rest { options with caUnreadable := some value }
      else if flag == "--ca-absent" then
        parseOptions rest { options with caAbsent := some value }
      else if flag == "--peer-port" then
        parseOptions rest { options with peerPort := some value }
      else if flag == "--client-alpn" then
        parseOptions rest { options with clientAlpn := some value }
      else if flag == "--client-cert" then
        parseOptions rest { options with clientCert := some value }
      else if flag == "--client-key" then
        parseOptions rest { options with clientKey := some value }
      else if flag == "--bad-cert" then
        parseOptions rest { options with badCert := some value }
      else if flag == "--bad-key" then
        parseOptions rest { options with badKey := some value }
      else if flag == "--other-key" then
        parseOptions rest { options with otherKey := some value }
      else if flag == "--peer-port-no-identity" then
        parseOptions rest { options with peerPortNoIdentity := some value }
      else if flag == "--peer-port-tls12" then
        parseOptions rest { options with peerPortTls12 := some value }
      else if flag == "--peer-port-pha-control" then
        parseOptions rest { options with peerPortPhaControl := some value }
      else if flag == "--request" then
        parseOptions rest { options with expectedRequest := some value }
      else if flag == "--buffered-response" then
        parseOptions rest { options with bufferedResponse := some value }
      else
        throw s!"unknown argument {flag}"

/-! ## The cases -/

private def requireCa (options : Options) : Except String String :=
  match options.ca with
  | some ca => pure ca
  | none => throw "this case needs --ca <path to the trusted CA file>"

/-- Join the individual check failures into the one result line a case emits, so a failure in one check does not
    hide the outcome of another. -/
private def joinReasons : List String → String
  | [] => ""
  | [reason] => reason
  | reason :: rest => reason ++ "; " ++ joinReasons rest

/-- The verified exchange: the handshake completes, a write is accepted, plaintext comes back, the client's
    shutdown bytes are drained to the peer, and the peer's answering close_notify reads as a clean end. `host`
    is the peer identity the client verifies and `--ca` the trust anchor it verifies against. The positive
    controls for `C2`-`C4` all reach this exchange: `C2-trusted` differs from `C2` in the trust anchor alone,
    `C3-name-match` differs from `C3` in `host` alone, and `C4-compatible` keeps both inputs and differs from
    `C4` only in the peer's own configuration. -/
private def caseVerified (options : Options) (host : String) : IO CaseResult := do
  let ca ← match requireCa options with
    | .ok ca => pure ca
    | .error message => return .fail message
  withPeer options fun peer => do
    match ← sctlsNew host (some ca) none none "" false with
    | .error error => return .fail s!"setup was refused with {error.describe}"
    | .ok session =>
        try
          match ← pumpHandshake session peer false pumpFuel with
          | .refused error => return .fail s!"the handshake was refused with {error.describe}"
          | .stuck reason => return .fail reason
          | .complete =>
              match ← writeAll session peer "ping".toUTF8 0 pumpFuel with
              | .error reason => return .fail s!"the write failed: {reason}"
              | .ok _ =>
                  let (received, stop) ← readLoop session peer true false 0 pumpFuel
                  if received = 0 then
                    return .fail "the peer sent no plaintext"
                  match stop with
                  | .progress =>
                      match ← sctlsShutdown session with
                      | .queued => do
                          drainOutput session peer pumpFuel
                          let (_, stop) ← readLoop session peer false false 0 pumpFuel
                          match stop with
                          | .clean => return .pass
                          | .progress => return .fail "the read stopped before the peer's close_notify"
                          | .refused error => return .fail s!"the read was refused with {error.describe}"
                          | .stuck reason => return .fail reason
                      | outcome =>
                          return .fail s!"the shutdown reported {outcome.describe}, expected queued"
                  | .clean => return .fail "the peer ended before the exchange carried plaintext"
                  | .refused error => return .fail s!"the read was refused with {error.describe}"
                  | .stuck reason => return .fail reason
        finally
          sctlsFree session

/-- C2-C4: a peer the session must refuse, with the typed check that must refuse it. -/
private def caseRefusal (options : Options) (expected : BridgeError) : IO CaseResult := do
  let ca ← match requireCa options with
    | .ok ca => pure ca
    | .error message => return .fail message
  withPeer options fun peer => do
    match ← sctlsNew fixtureHost (some ca) none none "" false with
    | .error error => return .fail s!"setup was refused with {error.describe}"
    | .ok session =>
        try
          match ← pumpHandshake session peer false pumpFuel with
          | .complete => return .fail "the handshake completed for a peer that must be refused"
          | .stuck reason => return .fail reason
          | .refused error =>
              if error == expected then
                return .pass
              else
                return .fail s!"refused with {error.describe}, expected {expected.describe}"
        finally
          sctlsFree session

/-- Require that creating a session with this CA path is refused with exactly `expected`, naming the path in any
    other outcome. -/
private def expectCaRefusal (path : String) (expected : BridgeError) (what : String) :
    IO (Option String) := do
  match ← sctlsNew fixtureHost (some path) none none "" false with
  | .ok session => do
      sctlsFree session
      return some s!"setup accepted {what}"
  | .error error =>
      if error == expected then
        return none
      else
        return some s!"setup refused {what} with {error.describe}, expected {expected.describe}"

/-- C5: the readable trust anchor is accepted, a path where no file exists is refused as `setup`, and an
    existing unreadable file is refused as `caFile`, all before any handshake. The absent path is
    `--ca-absent` when passed, otherwise the CA path with `.absent` appended; the case refuses to proceed if
    that path exists. Every check runs even when an earlier one fails, and the diagnostic names the path, the
    refusal it observed, and the refusal it expected. -/
private def caseC5 (options : Options) : IO CaseResult := do
  let ca ← match requireCa options with
    | .ok ca => pure ca
    | .error message => return .fail message
  let unreadable ← match options.caUnreadable with
    | some path => pure path
    | none => return .fail "C5 needs --ca-unreadable <path to the unreadable CA file>"
  let absent ← match options.caAbsent with
    | some path => pure path
    | none => pure (ca ++ ".absent")
  if ← (System.FilePath.mk absent).pathExists then
    return .fail s!"the absent CA path {absent} exists; pass --ca-absent <a path where no file exists>"
  let mut reasons : List String := []
  match ← sctlsNew fixtureHost (some ca) none none "" false with
  | .error error => reasons := reasons ++ [s!"setup refused the readable CA file at {ca} with {error.describe}"]
  | .ok session => sctlsFree session
  match ← expectCaRefusal absent .setup s!"the absent CA path at {absent}" with
  | some reason => reasons := reasons ++ [reason]
  | none => pure ()
  match ← expectCaRefusal unreadable .caFile s!"the CA path at {unreadable}" with
  | some reason => reasons := reasons ++ [reason]
  | none => pure ()
  if reasons.isEmpty then
    return .pass
  else
    return .fail (joinReasons reasons)

/-- The client's ALPN offer, which the driver passes with `--client-alpn` and the C6 cases configure on the
    session verbatim. -/
private def requireClientAlpn (options : Options) : Except String String :=
  match options.clientAlpn with
  | some offer => pure offer
  | none => throw "this case needs --client-alpn <the client's ALPN offer>"

/-- C6: the handshake completes with the driver's offer configured on the session, and the session reports the
    protocol the peer selected. -/
private def caseAlpn (options : Options) (expected : Option String) : IO CaseResult := do
  let ca ← match requireCa options with
    | .ok ca => pure ca
    | .error message => return .fail message
  let offered ← match requireClientAlpn options with
    | .ok offer => pure offer
    | .error message => return .fail message
  withPeer options fun peer => do
    match ← sctlsNew fixtureHost (some ca) none none offered false with
    | .error error => return .fail s!"setup was refused with {error.describe}"
    | .ok session =>
        try
          match ← pumpHandshake session peer false pumpFuel with
          | .refused error => return .fail s!"the handshake was refused with {error.describe}"
          | .stuck reason => return .fail reason
          | .complete =>
              let selected ← sctlsAlpnSelected session
              if selected == expected then
                return .pass
              else
                return .fail s!"negotiated {describeOption selected}, expected {describeOption expected}"
        finally
          sctlsFree session

/-- C7: plaintext then either a clean close_notify end or a refused truncated stream. -/
private def caseEnd (options : Options) (expectClean : Bool) : IO CaseResult := do
  let ca ← match requireCa options with
    | .ok ca => pure ca
    | .error message => return .fail message
  withPeer options fun peer => do
    match ← sctlsNew fixtureHost (some ca) none none "" false with
    | .error error => return .fail s!"setup was refused with {error.describe}"
    | .ok session =>
        try
          match ← pumpHandshake session peer false pumpFuel with
          | .refused error => return .fail s!"the handshake was refused with {error.describe}"
          | .stuck reason => return .fail reason
          | .complete =>
              let (received, stop) ← readLoop session peer false false 0 pumpFuel
              if received = 0 then
                return .fail "the peer sent no plaintext before ending"
              match stop with
              | .clean =>
                  if expectClean then
                    return .pass
                  else
                    return .fail "a stream without close_notify was accepted as a clean end"
              | .refused .truncated =>
                  if expectClean then
                    return .fail "a peer close_notify was refused as truncated"
                  else
                    return .pass
              | .refused error => return .fail s!"the read was refused with {error.describe}"
              | .progress => return .fail "the read stopped before the end"
              | .stuck reason => return .fail reason
        finally
          sctlsFree session

/-- C8's no-peer setup controls: repeated create/free cycles so the leak check exercises the setup and release
    paths many times, a `caFile` refusal for an unreadable CA file, and `setup` refusals for values the bridge
    cannot represent as the C strings its entry points take. -/
private partial def leakCycles (ca : String) (cycles : Nat) : IO (Option String) := do
  if cycles = 0 then
    return none
  match ← sctlsNew fixtureHost (some ca) none none "h2,http/1.1" false with
  | .error error => return some s!"create with ALPN was refused with {error.describe}"
  | .ok session => do
      sctlsFree session
      match ← sctlsNew fixtureHost (some ca) none none "" false with
      | .error error => return some s!"create without ALPN was refused with {error.describe}"
      | .ok session => do
          sctlsFree session
          leakCycles ca (cycles - 1)

/-- Require that creating a session with these settings is refused as `setup`, naming the value in any other
    outcome. -/
private def expectSetupRefusal (host : String) (ca : Option String) (alpn : String)
    (what : String) : IO (Option String) := do
  match ← sctlsNew host ca none none alpn false with
  | .error .setup => return none
  | .error error => return some s!"setup refused {what} with {error.describe}, expected setup"
  | .ok session => do
      sctlsFree session
      return some s!"setup accepted {what}"

/-- A string with a NUL byte between `before` and `after`. The native entry points take C strings, so such a
    value can only be refused on its length; a bridge that truncates at the NUL would accept it. -/
private def withEmbeddedNul (before after : String) : String :=
  before ++ "\x00" ++ after

/-- C8: the setup path's allocation balance and typed refusals, none of which needs a peer. The three
    embedded-NUL checks all run even when an earlier one fails, so the single result line names every value
    the setup path wrongly accepted. -/
private def caseC8 (options : Options) : IO CaseResult := do
  let ca ← match requireCa options with
    | .ok ca => pure ca
    | .error message => return .fail message
  -- The affirmative controls for the NUL refusals below: the ordinary host, readable CA file, and a valid
  -- ALPN list must all reach a created session.
  match ← sctlsNew fixtureHost (some ca) none none "" false with
  | .error error => return .fail s!"setup refused the ordinary host with {error.describe}"
  | .ok session => sctlsFree session
  match ← sctlsNew fixtureHost (some ca) none none "h2,http/1.1" false with
  | .error error => return .fail s!"setup refused a valid ALPN list with {error.describe}"
  | .ok session => sctlsFree session
  match ← leakCycles ca 64 with
  | some reason => return .fail reason
  | none => pure ()
  let unreadable_refusal ← match options.caUnreadable with
    | none => pure none
    | some unreadable =>
        match ← sctlsNew fixtureHost (some unreadable) none none "" false with
        | .ok session => do
            sctlsFree session
            pure (some "setup accepted an unreadable CA file")
        | .error error =>
            if error == .caFile then
              pure none
            else
              pure (some s!"setup refused the unreadable CA file with {error.describe}")
  match unreadable_refusal with
  | some reason => return .fail reason
  | none => pure ()
  let mut reasons : List String := []
  match ← expectSetupRefusal (withEmbeddedNul "local" "host") (some ca) ""
      "a host carrying an embedded NUL" with
  | some reason => reasons := reasons ++ [reason]
  | none => pure ()
  match ← expectSetupRefusal fixtureHost (some (withEmbeddedNul ca "unreadable")) ""
      "a CA path carrying an embedded NUL" with
  | some reason => reasons := reasons ++ [reason]
  | none => pure ()
  match ← expectSetupRefusal fixtureHost (some ca) (withEmbeddedNul "h2" ",http/1.1")
      "an ALPN list carrying an embedded NUL" with
  | some reason => reasons := reasons ++ [reason]
  | none => pure ()
  if reasons.isEmpty then
    return .pass
  else
    return .fail (joinReasons reasons)

/-- C6-validation: the ALPN membership decision the handshake and the accessor apply, probed directly with the
    wire offer a session would send and a raw peer selection, so no peer is involved. Every row runs even when
    an earlier one fails, so the single result line names each decision that disagreed with the row. -/
private def caseC6Validation (_options : Options) : IO CaseResult := do
  let rows : List (String × ByteArray × ByteArray × Bool) := [
    ("a selection that is one protocol of the offer",
      ByteArray.mk #[2, 104, 50], ByteArray.mk #[104, 50], true),
    ("a selection outside the offer",
      ByteArray.mk #[2, 104, 50], ByteArray.mk #[119, 115], false),
    ("an empty selection",
      ByteArray.mk #[2, 104, 50], ByteArray.mk #[], false),
    ("a selection against an empty offer",
      ByteArray.mk #[], ByteArray.mk #[104, 50], false),
    ("a selection that is not valid UTF-8",
      ByteArray.mk #[2, 104, 50], ByteArray.mk #[255], false)
  ]
  let mut reasons : List String := []
  for (what, offered, selected, accept) in rows do
    match sctlsValidateSelected offered selected with
    | .ok _ =>
        if !accept then
          reasons := reasons ++ [s!"{what}: the selection was accepted"]
    | .error error =>
        if accept then
          reasons := reasons ++ [s!"{what}: the selection was refused with {error.describe}"]
        else if error != .handshake then
          reasons := reasons ++
            [s!"{what}: the selection was refused with {error.describe}, expected handshake"]
  if reasons.isEmpty then
    return .pass
  else
    return .fail (joinReasons reasons)

/-! ## Public session cases

The cases below drive `Tls.Session`, the library's public handle, rather than the bridge's opaque pointer. The
test still owns the socket and moves ciphertext between it and the session, so the peer exchange is the same
boundary the bridge cases use. -/

/-- The public session's refusal name, for the one-line result. -/
private def describeSessionError : Tls.Error → String
  | .caFile => "caFile"
  | .untrustedCa => "untrustedCa"
  | .hostnameMismatch => "hostnameMismatch"
  | .protocolVersion => "protocolVersion"
  | .truncated => "truncated"
  | .record => "record"
  | .allocation => "allocation"
  | .setup => "setup"
  | .handshake => "handshake"
  | .clientCertificate => "clientCertificate"
  | .clientKey => "clientKey"
  | .clientKeyCheck => "clientKeyCheck"
  | .clientIdentityRequired => "clientIdentityRequired"

/-- The public session's shutdown outcome, for the one-line result. -/
private def describeSessionShutdown : Tls.ShutdownOutcome → String
  | .queued => "queued"
  | .wantRead => "wantRead"
  | .wantWrite => "wantWrite"
  | .refused => "refused"

/-- Open the public session for the fixture host, the case's trust anchor, and `alpn`. -/
private def openSession (options : Options) (alpn : Array String) :
    IO (Except String Tls.Session) := do
  let ca ← match requireCa options with
    | .ok ca => pure ca
    | .error message => return .error message
  match ← Tls.Session.new { host := fixtureHost, caFile := some ca, alpn := alpn } with
  | .error error => return .error s!"setup was refused with {describeSessionError error}"
  | .ok session => return .ok session

/-- Send every ciphertext chunk the public session has produced, until it reports none. -/
private partial def drainSessionOutput (session : Tls.Session) (peer : Peer) (fuel : Nat) :
    IO Unit := do
  if fuel = 0 then
    throw (IO.userError "the session kept producing ciphertext")
  let bytes ← Tls.Session.takeOutput session
  if bytes.isEmpty then
    pure ()
  else do
    peer.send bytes
    drainSessionOutput session peer (fuel - 1)

/-- Every byte the peer sends before it reports its transport end, collected in order. Only `recv = none` is
    that end: a receive failure such as the deadline propagates, so a timeout or a reset is never read as an
    orderly end of the stream. -/
private partial def receiveAllBytes (peer : Peer) (received : ByteArray) (fuel : Nat) :
    IO ByteArray := do
  if fuel = 0 then
    throw (IO.userError "the peer did not end its transport")
  match ← peer.recv with
  | none => pure received
  | some bytes => receiveAllBytes peer (received ++ bytes) (fuel - 1)

/-- Whether one transport write fails, so a caller can keep its session state while recording the failure. -/
private def transportWriteFails (peer : Peer) (bytes : ByteArray) : IO Bool :=
  try
    peer.send bytes
    pure false
  catch _ => pure true

private inductive SessionHandshake where
  | complete
  | refused (error : Tls.Error)
  | stuck (reason : String)

/-- Drive the public handshake, feeding what the peer sends and sending what it wants. -/
private partial def pumpSessionHandshake (session : Tls.Session) (peer : Peer)
    (inputEnded : Bool) (fuel : Nat) : IO SessionHandshake := do
  if fuel = 0 then
    return .stuck "the handshake did not complete"
  match ← Tls.Session.handshake session with
  | .error error => return .refused error
  | .ok .complete => do
      drainSessionOutput session peer pumpFuel
      return .complete
  | .ok .wantOutput => do
      drainSessionOutput session peer pumpFuel
      pumpSessionHandshake session peer inputEnded (fuel - 1)
  | .ok .wantInput => do
      drainSessionOutput session peer pumpFuel
      if inputEnded then
        return .stuck "the handshake wants input after the transport ended"
      match ← peer.recv with
      | some bytes =>
          match ← Tls.Session.feed session bytes with
          | .error error => return .refused error
          | .ok _ => pumpSessionHandshake session peer inputEnded (fuel - 1)
      | none => do
          Tls.Session.inputEof session
          pumpSessionHandshake session peer true (fuel - 1)

private inductive SessionRead where
  | clean
  | refused (error : Tls.Error)
  | stuck (reason : String)

/-- Read plaintext until the peer's close_notify ends the stream, accumulating every chunk in order. -/
private partial def readSessionToEnd (session : Tls.Session) (peer : Peer) (inputEnded : Bool)
    (received : ByteArray) (fuel : Nat) : IO (ByteArray × SessionRead) := do
  if fuel = 0 then
    return (received, .stuck "the read did not reach an end")
  match ← Tls.Session.read session readChunk.toNat with
  | .error error => return (received, .refused error)
  | .ok .eof => return (received, .clean)
  | .ok (.data bytes) => do
      drainSessionOutput session peer pumpFuel
      readSessionToEnd session peer inputEnded (received ++ bytes) (fuel - 1)
  | .ok .wantWrite => do
      drainSessionOutput session peer pumpFuel
      readSessionToEnd session peer inputEnded received (fuel - 1)
  | .ok .wantRead => do
      drainSessionOutput session peer pumpFuel
      if inputEnded then
        return (received, .stuck "the read wants input after the transport ended")
      match ← peer.recv with
      | some bytes =>
          match ← Tls.Session.feed session bytes with
          | .error error => return (received, .refused error)
          | .ok _ => readSessionToEnd session peer inputEnded received (fuel - 1)
      | none => do
          Tls.Session.inputEof session
          readSessionToEnd session peer true received (fuel - 1)

/-- Write `plaintext` from `offset`, draining output after every step. The result carries the first accepted
    count, so the caller can see that the bridge accepted a short prefix and the write resumed at
    `offset + count`. -/
private partial def writeSessionAll (session : Tls.Session) (peer : Peer) (plaintext : ByteArray)
    (offset : USize) (first : Option USize) (fuel : Nat) :
    IO (Except String (Option USize)) := do
  if offset ≥ plaintext.size.toUSize then
    return .ok first
  if fuel = 0 then
    return .error "the write did not accept the buffer"
  match ← Tls.Session.write session plaintext offset with
  | .error error => return .error s!"the write was refused with {describeSessionError error}"
  | .ok (.written count) => do
      drainSessionOutput session peer pumpFuel
      if count = 0 then
        return .error "the write accepted no bytes before the buffer ended"
      let firstCount := match first with
        | none => some count
        | some previous => some previous
      writeSessionAll session peer plaintext (offset + count) firstCount (fuel - 1)
  | .ok .wantWrite => do
      drainSessionOutput session peer pumpFuel
      writeSessionAll session peer plaintext offset first (fuel - 1)
  | .ok .wantRead => do
      drainSessionOutput session peer pumpFuel
      match ← peer.recv with
      | some bytes =>
          match ← Tls.Session.feed session bytes with
          | .error error => return .error s!"the feed was refused with {describeSessionError error}"
          | .ok _ => writeSessionAll session peer plaintext offset first (fuel - 1)
      | none => do
          Tls.Session.inputEof session
          writeSessionAll session peer plaintext offset first (fuel - 1)

/-- The 40,000-byte payload is a sequence of two-byte position counters, so a dropped or reordered range
    cannot compare equal to the expected order. -/
private def orderedPayload : ByteArray :=
  ByteArray.mk (Array.range 40000 |>.map (fun index =>
    let position := index / 2
    if index % 2 = 0 then
      UInt8.ofNat ((position / 256) % 256)
    else
      UInt8.ofNat (position % 256)))

/-- The ALPN offer the public cases configure, in preference order. -/
private def sessionAlpnOffer (options : Options) : Except String (Array String) := do
  let offer ← requireClientAlpn options
  pure (offer.splitOn ",").toArray

/-- S6-stall: after the handshake the echo peer has no application data, so a public read reports
    `wantRead` rather than blocking or inventing an end. -/
private def caseS6Stall (options : Options) : IO CaseResult := do
  withPeer options fun peer => do
    let session ← match ← openSession options #[] with
      | .ok session => pure session
      | .error message => return .fail message
    try
      match ← pumpSessionHandshake session peer false pumpFuel with
      | .refused error => return .fail s!"the handshake was refused with {describeSessionError error}"
      | .stuck reason => return .fail reason
      | .complete =>
          match ← Tls.Session.read session 1024 with
          | .error error => return .fail s!"the read was refused with {describeSessionError error}"
          | .ok .wantRead => return .pass
          | .ok .wantWrite => return .fail "the read asked to write before the peer sent data"
          | .ok (.data _) => return .fail "the read returned plaintext before the peer sent data"
          | .ok .eof => return .fail "the read reported an end before the peer sent data"
    finally
      Tls.Session.free session

/-- S7-write-order: the first write accepts a short prefix; resuming at `offset + count` hands over the whole
    payload, and the peer's echo returns exactly that payload in order before its close_notify. -/
private def caseS7WriteOrder (options : Options) : IO CaseResult := do
  withPeer options fun peer => do
    let session ← match ← openSession options #[] with
      | .ok session => pure session
      | .error message => return .fail message
    try
      match ← pumpSessionHandshake session peer false pumpFuel with
      | .refused error => return .fail s!"the handshake was refused with {describeSessionError error}"
      | .stuck reason => return .fail reason
      | .complete =>
          match ← writeSessionAll session peer orderedPayload 0 none pumpFuel with
          | .error reason => return .fail reason
          | .ok none => return .fail "the write accepted no bytes"
          | .ok (some first) =>
              if first.toNat >= orderedPayload.size then
                return .fail s!"the first write accepted {first.toNat} of {orderedPayload.size} bytes; no short write was observed"
              match ← Tls.Session.shutdown session with
              | .queued => do
                  drainSessionOutput session peer pumpFuel
                  let (received, stop) ← readSessionToEnd session peer false ByteArray.empty pumpFuel
                  match stop with
                  | .clean =>
                      if received.toList == orderedPayload.toList then
                        return .pass
                      else
                        return .fail s!"the peer echoed {received.size} bytes that did not match the {orderedPayload.size}-byte payload in order"
                  | .refused error => return .fail s!"the read was refused with {describeSessionError error}"
                  | .stuck reason => return .fail reason
              | outcome =>
                  return .fail s!"the shutdown reported {describeSessionShutdown outcome}, expected queued"
    finally
      Tls.Session.free session

/-- S9-session: the public session negotiates `h2`, reports `wantRead` while the echo peer is silent, accepts
    a positive short write of the 40,000-byte payload, resumes at `offset + count`, reads the exact ordered
    echo and a clean end, releases, and refuses a call after release. -/
private def caseS9Session (options : Options) : IO CaseResult := do
  let offered ← match sessionAlpnOffer options with
    | .ok offered => pure offered
    | .error message => return .fail message
  withPeer options fun peer => do
    let session ← match ← openSession options offered with
      | .ok session => pure session
      | .error message => return .fail message
    try
      match ← pumpSessionHandshake session peer false pumpFuel with
      | .refused error => return .fail s!"the handshake was refused with {describeSessionError error}"
      | .stuck reason => return .fail reason
      | .complete => do
          let selected ← Tls.Session.negotiatedAlpn session
          if selected != some "h2" then
            return .fail s!"negotiated {describeOption selected}, expected some h2"
          match ← Tls.Session.read session 1024 with
          | .error error => return .fail s!"the read was refused with {describeSessionError error}"
          | .ok .wantRead =>
              match ← writeSessionAll session peer orderedPayload 0 none pumpFuel with
              | .error reason => return .fail reason
              | .ok none => return .fail "the write accepted no bytes"
              | .ok (some first) =>
                  if first.toNat = 0 then
                    return .fail s!"the first write accepted no bytes of {orderedPayload.size}"
                  if first.toNat >= orderedPayload.size then
                    return .fail s!"the first write accepted {first.toNat} of {orderedPayload.size} bytes; no short write was observed"
                  match ← Tls.Session.shutdown session with
                  | .queued => do
                      drainSessionOutput session peer pumpFuel
                      let (received, stop) ← readSessionToEnd session peer false ByteArray.empty pumpFuel
                      match stop with
                      | .clean =>
                          if received.toList != orderedPayload.toList then
                            return .fail s!"the peer echoed {received.size} bytes that did not match the {orderedPayload.size}-byte payload in order"
                          Tls.Session.free session
                          Tls.Session.free session
                          let refused ← try
                              let _ ← Tls.Session.read session 1
                              pure false
                            catch error =>
                              let message := IO.Error.toString error
                              pure (message.contains "Tls.Session.read" && message.contains "already freed")
                          if refused then
                            return .pass
                          else
                            return .fail "a call after free did not fail with the operation-naming error"
                      | .refused error => return .fail s!"the read was refused with {describeSessionError error}"
                      | .stuck reason => return .fail reason
                  | outcome =>
                      return .fail s!"the shutdown reported {describeSessionShutdown outcome}, expected queued"
          | .ok .wantWrite => return .fail "the read asked to write while the peer was silent"
          | .ok (.data _) => return .fail "the read returned plaintext while the peer was silent"
          | .ok .eof => return .fail "the read reported an end while the peer was silent"
    finally
      Tls.Session.free session

/-- S10-close: after a caller hands over a 1,000-byte prefix of the request and stops, the session is at rest
    between records. `shutdown` reports `queued`, the drained close_notify reaches the echo peer, the peer echoes
    exactly that prefix, and its answering close_notify ends the stream cleanly. -/
private def caseS10Close (options : Options) : IO CaseResult := do
  withPeer options fun peer => do
    let session ← match ← openSession options #[] with
      | .ok session => pure session
      | .error message => return .fail message
    try
      match ← pumpSessionHandshake session peer false pumpFuel with
      | .refused error => return .fail s!"the handshake was refused with {describeSessionError error}"
      | .stuck reason => return .fail reason
      | .complete => do
          let requestPrefix := orderedPayload.extract 0 1000
          match ← Tls.Session.write session requestPrefix 0 with
          | .error error => return .fail s!"the write was refused with {describeSessionError error}"
          | .ok .wantRead => return .fail "the write wanted input; no at-rest write was observed"
          | .ok .wantWrite => return .fail "the write wanted output; no at-rest write was observed"
          | .ok (.written count) => do
              if count.toNat != requestPrefix.size then
                return .fail s!"the write accepted {count.toNat} of {requestPrefix.size} bytes"
              drainSessionOutput session peer pumpFuel
              match ← Tls.Session.shutdown session with
              | .queued => do
                  drainSessionOutput session peer pumpFuel
                  let (received, stop) ← readSessionToEnd session peer false ByteArray.empty pumpFuel
                  match stop with
                  | .clean =>
                      if received.toList == requestPrefix.toList then
                        return .pass
                      else
                        return .fail s!"the peer echoed {received.size} bytes that did not match the {requestPrefix.size}-byte prefix"
                  | .refused error => return .fail s!"the read was refused with {describeSessionError error}"
                  | .stuck reason => return .fail reason
              | outcome =>
                  return .fail s!"the shutdown reported {describeSessionShutdown outcome}, expected queued"
    finally
      Tls.Session.free session

/-- S10-refused: a session whose handshake never started reports `refused` from shutdown and queues no output,
    so the caller reports an abrupt close instead of claiming a close_notify that was never produced. -/
private def caseS10Refused (options : Options) : IO CaseResult := do
  let session ← match ← openSession options #[] with
    | .ok session => pure session
    | .error message => return .fail message
  try
    match ← Tls.Session.shutdown session with
    | .refused => do
        let output ← Tls.Session.takeOutput session
        if output.isEmpty then
          return .pass
        else
          return .fail s!"a refused shutdown queued {output.size} bytes"
    | outcome =>
        return .fail s!"the shutdown reported {describeSessionShutdown outcome}, expected refused before the handshake"
  finally
    Tls.Session.free session

/-- S12-abandon: the caller hands a short payload to the session and abandons it without ever taking or sending
    the ciphertext the write queued. `takeOutput` then reports nothing, a later write fails with an `IO.Error`
    naming `Tls.Session.write` and the abandonment, and `shutdown` reports `refused` with no output queued. The
    caller then ends the transport, so the reporting echo peer sees a truncated read with no received shutdown
    for that one connection. -/
private def caseS12Abandon (options : Options) : IO CaseResult := do
  withPeer options fun peer => do
    let session ← match ← openSession options #[] with
      | .ok session => pure session
      | .error message => return .fail message
    try
      match ← pumpSessionHandshake session peer false pumpFuel with
      | .refused error => return .fail s!"the handshake was refused with {describeSessionError error}"
      | .stuck reason => return .fail reason
      | .complete => do
          let payload := orderedPayload.extract 0 32
          match ← Tls.Session.write session payload 0 with
          | .error error => return .fail s!"the write was refused with {describeSessionError error}"
          | .ok .wantRead => return .fail "the write wanted input; no at-rest write was observed"
          | .ok .wantWrite => return .fail "the write wanted output; no at-rest write was observed"
          | .ok (.written count) => do
              if count.toNat != payload.size then
                return .fail s!"the write accepted {count.toNat} of {payload.size} bytes"
              Tls.Session.abandon session
              let queued ← Tls.Session.takeOutput session
              if !queued.isEmpty then
                return .fail s!"an abandoned session queued {queued.size} bytes of output"
              let abandonedWrite ← try
                  let _ ← Tls.Session.write session payload 0
                  pure false
                catch error =>
                  let message := IO.Error.toString error
                  pure (message.contains "Tls.Session.write" && message.contains "abandoned")
              if !abandonedWrite then
                return .fail
                  "a write on an abandoned session did not fail with an IO.Error naming Tls.Session.write and the abandonment"
              match ← Tls.Session.shutdown session with
              | .refused => do
                  let remaining ← Tls.Session.takeOutput session
                  if !remaining.isEmpty then
                    return .fail s!"a refused shutdown after abandonment queued {remaining.size} bytes"
                  peer.shutdown
                  return .pass
              | outcome =>
                  return .fail s!"the shutdown reported {describeSessionShutdown outcome}, expected refused after abandonment"
    finally
      Tls.Session.free session

/-! ## Failure observation cases

These cases drive the public `Tls.Session.failure?`, which observes a terminal TLS refusal without consuming
buffered plaintext. The peer cases use the existing local OpenSSL peer on loopback; the record case supplies
malformed bytes through the public `feed` boundary and needs no peer. -/

/-- The refusal a public read carries, or why the read did not reach one. -/
private def describeReadRefusal : Except Tls.Error Tls.ReadOutcome → String
  | .error error => describeSessionError error
  | .ok .eof => "eof"
  | .ok .wantRead => "wantRead"
  | .ok .wantWrite => "wantWrite"
  | .ok (.data bytes) => s!"{bytes.size} plaintext byte(s)"

/-- Feed the peer's chunks and query `failure?` after each, stopping as soon as it reports a fatal alert. A
    transport end or a receive failure before that alert is a failure of the case, never an end of input, so a
    later reset after the alert is neither consumed nor mistaken for one. -/
private partial def feedUntilAlert (session : Tls.Session) (peer : Peer) (fuel : Nat) :
    IO (Except String Tls.Error) := do
  if fuel = 0 then
    return .error "the peer sent no fatal alert before the pump fuel ran out"
  let received : Option ByteArray ← try
      peer.recv
    catch error =>
      return .error s!"the transport failed before the peer's fatal alert: {IO.Error.toString error}"
  match received with
  | none => return .error "the peer ended its transport before sending a fatal alert"
  | some bytes =>
      match ← Tls.Session.feed session bytes with
      | .error error =>
          return .error s!"feeding the peer's bytes was refused with {describeSessionError error}"
      | .ok _ =>
          match ← Tls.Session.failure? session with
          | some error => return .ok error
          | none => feedUntilAlert session peer (fuel - 1)

/-- The collector accepts only `recv = none` as the transport's end: the preloaded marker survives that report,
    while the deadline error a silent peer raises must propagate rather than be returned as the marker. -/
private def checkReceiveCollector (fuel : Nat) : IO (Except String Unit) := do
  let marker : ByteArray := "preloaded collector marker".toUTF8
  let endedPeer : Peer :=
    { send := fun _ => pure ()
      recv := pure none
      shutdown := pure () }
  let ended ← receiveAllBytes endedPeer marker fuel
  if ended != marker then
    return .error "the collector dropped the preloaded bytes when the peer reported its transport end"
  let silentPeer : Peer :=
    { send := fun _ => pure ()
      recv := throw (IO.userError "the peer sent nothing before the deadline")
      shutdown := pure () }
  try
    let collected ← receiveAllBytes silentPeer marker fuel
    return .error s!"the collector returned {collected.size} byte(s) after a receive deadline instead of propagating it"
  catch error =>
    let message := IO.Error.toString error
    if message.contains "the peer sent nothing before the deadline" then
      return .ok ()
    else
      return .error s!"the collector raised '{message}' instead of the receive deadline"

/-- S13-alert: a no-identity session's client-side handshake reports `.complete` once it has sent its Finished
    message, but the strict peer answers with a `certificate_required` alert instead of accepting the session.
    The alert chunks are fed without a read first and `failure?` stops the pump as soon as it reports that
    refusal; the following read replays the same typed refusal rather than reporting an end. -/
private def caseS13Alert (options : Options) : IO CaseResult := do
  withPeer options fun peer => do
    let session ← match ← openSession options #[] with
      | .ok session => pure session
      | .error message => return .fail message
    try
      match ← pumpSessionHandshake session peer false pumpFuel with
      | .refused error => return .fail s!"the handshake was refused with {describeSessionError error}"
      | .stuck reason => return .fail reason
      | .complete => do
          match ← feedUntilAlert session peer pumpFuel with
          | .error reason => return .fail reason
          | .ok alertError => do
              let readOutcome ← Tls.Session.read session 1024
              match readOutcome with
              | .error replayError =>
                  if alertError != replayError then
                    return .fail s!"failure? observed {describeSessionError alertError} but the following read was refused with {describeSessionError replayError}"
                  if alertError != .clientIdentityRequired then
                    return .fail s!"failure? and the following read both reported {describeSessionError alertError}, expected clientIdentityRequired"
                  return .pass
              | outcome =>
                  return .fail s!"failure? observed {describeSessionError alertError}, but the following read was {describeReadRefusal outcome}"
    finally
      Tls.Session.free session

/-- S13-other-alert: after a TLS 1.2 handshake, the caller sends a ChangeCipherSpec record the established
    session never expects. The peer answers it with a fatal alert; the alert chunks are fed without a read
    first, `failure?` stops the pump as soon as it reports the alert, and the following read replays the same
    existing `.record` refusal. -/
private def caseS13OtherAlert (options : Options) : IO CaseResult := do
  withPeer options fun peer => do
    let session ← match ← openSession options #[] with
      | .ok session => pure session
      | .error message => return .fail message
    try
      match ← pumpSessionHandshake session peer false pumpFuel with
      | .refused error => return .fail s!"the handshake was refused with {describeSessionError error}"
      | .stuck reason => return .fail reason
      | .complete => do
          -- A ChangeCipherSpec record after the handshake is not expected at this point in the stream, so the
          -- peer must refuse it with a fatal alert instead of treating it as application input.
          let unexpectedCcs : ByteArray := ByteArray.mk #[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]
          try
            peer.send unexpectedCcs
          catch error =>
            return .fail s!"sending the post-handshake ChangeCipherSpec failed: {IO.Error.toString error}"
          match ← feedUntilAlert session peer pumpFuel with
          | .error reason => return .fail reason
          | .ok alertError => do
              let readOutcome ← Tls.Session.read session 1024
              match readOutcome with
              | .error replayError =>
                  if alertError != .record then
                    return .fail s!"failure? reported {describeSessionError alertError}, expected the existing record mapping for the peer's fatal alert"
                  if replayError != alertError then
                    return .fail s!"failure? observed {describeSessionError alertError} but the following read was refused with {describeSessionError replayError}"
                  return .pass
              | outcome =>
                  return .fail s!"failure? observed {describeSessionError alertError}, but the following read was {describeReadRefusal outcome}"
    finally
      Tls.Session.free session

/-- S13-buffered: the peer sends its complete response and then ends the transport; the caller's transport
    write of the request fails. Every response byte the peer sent is fed, `failure?` reports no failure while
    the plaintext is still buffered, and the reads return exactly that response in order. -/
private def caseS13Buffered (options : Options) : IO CaseResult := do
  match ← checkReceiveCollector pumpFuel with
  | .error reason => return .fail reason
  | .ok () => pure ()
  let expected ← match options.bufferedResponse with
    | some text => pure text.toUTF8
    | none => return .fail "this case needs --buffered-response <the peer's response plaintext>"
  withPeer options fun peer => do
    let session ← match ← openSession options #[] with
      | .ok session => pure session
      | .error message => return .fail message
    try
      match ← pumpSessionHandshake session peer false pumpFuel with
      | .refused error => return .fail s!"the handshake was refused with {describeSessionError error}"
      | .stuck reason => return .fail reason
      | .complete => do
          let responseCiphertext ← receiveAllBytes peer ByteArray.empty pumpFuel
          match ← Tls.Session.feed session responseCiphertext with
          | .error error =>
              return .fail s!"feeding the peer's response was refused with {describeSessionError error}"
          | .ok _ => pure ()
          Tls.Session.inputEof session
          -- The peer has ended, so the caller's transport refuses the request ciphertext the session queues.
          let endedPeer : Peer :=
            { peer with send := fun _ => throw (IO.userError "the transport write failed") }
          let writeFailure ←
            match ← Tls.Session.write session "caller request".toUTF8 0 with
            | .error error =>
                pure (some s!"the session refused the write with {describeSessionError error}")
            | .ok .wantRead => pure (some "the write wanted input before queueing the request")
            | .ok .wantWrite => pure (some "the write wanted output before queueing the request")
            | .ok (.written count) =>
                if count.toNat = 0 then
                  pure (some "the write accepted no bytes")
                else do
                  let ciphertext ← Tls.Session.takeOutput session
                  if ciphertext.isEmpty then
                    pure (some "the write queued no ciphertext for the transport")
                  else if ← transportWriteFails endedPeer ciphertext then
                    pure none
                  else
                    pure (some "the transport accepted the queued ciphertext")
          match writeFailure with
          | some reason => return .fail s!"the caller's transport write did not fail: {reason}"
          | none => pure ()
          match ← Tls.Session.failure? session with
          | some error =>
              return .fail s!"failure? reported {describeSessionError error} while the peer's complete response was still buffered"
          | none => pure ()
          let (received, stop) ← readSessionToEnd session peer true ByteArray.empty pumpFuel
          match stop with
          | .refused .truncated =>
              if received.toList == expected.toList then
                return .pass
              else
                return .fail s!"the reads returned {received.size} bytes that did not match the peer's {expected.size}-byte response in order"
          | .refused error =>
              return .fail s!"the read was refused with {describeSessionError error}, expected the peer's truncated end"
          | .clean =>
              return .fail "the read reported a clean end for a peer that sent no close_notify"
          | .stuck reason => return .fail reason
    finally
      Tls.Session.free session

/-- S13-idle: on an established but idle session, `failure?` reports no failure and the read keeps its existing
    `wantRead` outcome. -/
private def caseS13Idle (options : Options) : IO CaseResult := do
  withPeer options fun peer => do
    let session ← match ← openSession options #[] with
      | .ok session => pure session
      | .error message => return .fail message
    try
      match ← pumpSessionHandshake session peer false pumpFuel with
      | .refused error => return .fail s!"the handshake was refused with {describeSessionError error}"
      | .stuck reason => return .fail reason
      | .complete => do
          match ← Tls.Session.failure? session with
          | some error =>
              return .fail s!"failure? reported {describeSessionError error} for an idle session"
          | none => pure ()
          match ← Tls.Session.read session 1024 with
          | .ok .wantRead => return .pass
          | outcome => return .fail s!"the read after failure? was {describeReadRefusal outcome}, expected wantRead"
    finally
      Tls.Session.free session

/-- S13-abort: the peer ends the transport with no TLS alert and no close_notify. After every received byte is
    fed and the end is reported, `failure?` reports no failure, while the read still names the truncation. -/
private def caseS13Abort (options : Options) : IO CaseResult := do
  match ← checkReceiveCollector pumpFuel with
  | .error reason => return .fail reason
  | .ok () => pure ()
  withPeer options fun peer => do
    let session ← match ← openSession options #[] with
      | .ok session => pure session
      | .error message => return .fail message
    try
      match ← pumpSessionHandshake session peer false pumpFuel with
      | .refused error => return .fail s!"the handshake was refused with {describeSessionError error}"
      | .stuck reason => return .fail reason
      | .complete => do
          let remaining ← receiveAllBytes peer ByteArray.empty pumpFuel
          match ← Tls.Session.feed session remaining with
          | .error error =>
              return .fail s!"feeding the peer's last bytes was refused with {describeSessionError error}"
          | .ok _ => pure ()
          Tls.Session.inputEof session
          match ← Tls.Session.failure? session with
          | some error =>
              return .fail s!"failure? reported {describeSessionError error} for a peer that ended without an alert"
          | none => pure ()
          match ← Tls.Session.read session 1024 with
          | .error .truncated => return .pass
          | outcome =>
              return .fail s!"the read after the alert-free end was {describeReadRefusal outcome}, expected truncated"
    finally
      Tls.Session.free session

/-- A complete TLS handshake record carrying an unknown handshake message type. The session can parse the
    record and must refuse it as a record failure; it is neither an alert nor an end of the transport. -/
private def malformedRecord : ByteArray :=
  ByteArray.mk #[0x16, 0x03, 0x03, 0x00, 0x04, 0x42, 0x00, 0x00, 0x00]

/-- S13-record: a session with no peer is fed a malformed TLS record through the public `feed`. `failure?`
    reports no failure because the stream failure is not an alert the peer stated, while the following read
    names the record failure. -/
private def caseS13Record (options : Options) : IO CaseResult := do
  let session ← match ← openSession options #[] with
    | .ok session => pure session
    | .error message => return .fail message
  try
    match ← Tls.Session.feed session malformedRecord with
    | .error error =>
        return .fail s!"feeding the malformed record was refused with {describeSessionError error}"
    | .ok _ => pure ()
    match ← Tls.Session.failure? session with
    | some error =>
        return .fail s!"failure? reported {describeSessionError error} for a stream failure that is not an alert"
    | none => pure ()
    match ← Tls.Session.read session 1024 with
    | .error .record => return .pass
    | outcome =>
        return .fail s!"the read after the malformed record was {describeReadRefusal outcome}, expected record"
  finally
    Tls.Session.free session

/-- S13-released: `failure?` on a freed session fails with the operation-naming error instead of reaching the
    released native handle or returning normally. -/
private def caseS13Released (options : Options) : IO CaseResult := do
  let session ← match ← openSession options #[] with
    | .ok session => pure session
    | .error message => return .fail message
  Tls.Session.free session
  let captured : Option String ← try
      let _ ← Tls.Session.failure? session
      pure none
    catch error =>
      pure (some (IO.Error.toString error))
  match captured with
  | none =>
      return .fail "failure? on a freed session returned normally instead of failing"
  | some message =>
      if message.contains "Tls.Session.failure?" && message.contains "already freed" then
        return .pass
      else
        return .fail s!"the post-free failure? raised '{message}', which does not name Tls.Session.failure?"

/-- S13-abandoned: `failure?` on an abandoned session reports no failure. Whether the abandoned branch reaches
    the bridge is a source property of the dispatcher, not something this case asserts internally. -/
private def caseS13Abandoned (options : Options) : IO CaseResult := do
  let session ← match ← openSession options #[] with
    | .ok session => pure session
    | .error message => return .fail message
  try
    Tls.Session.abandon session
    match ← Tls.Session.failure? session with
    | none => return .pass
    | some error =>
        return .fail s!"failure? reported {describeSessionError error} for an abandoned session"
  finally
    Tls.Session.free session

/-! ## Client identity cases

These cases drive `Tls.Session`, the public handle, and configure the identity pair in the `Tls.Config` each call
submits. The strict OpenSSL peer is started by the driver on loopback; the certificate and key files are
generated under the driver's temporary directory and passed in, never committed. -/

/-- Require one of the driver's path options, naming what the case needs. -/
private def requireValue (value : Option String) (what : String) : Except String String :=
  match value with
  | some path => pure path
  | none => throw s!"this case needs {what}"

private def requireClientIdentity (options : Options) : Except String (String × String) := do
  let cert ← requireValue options.clientCert "--client-cert <path to the client certificate>"
  let key ← requireValue options.clientKey "--client-key <path to the client private key>"
  pure (cert, key)

/-- The subject `openssl` reports for the certificate at exactly `path`, in RFC 2253 form such as
    `CN=sc-tls client identity`. The peer reports the subject of the certificate it verified with the same
    name-printing flags, so the two values are directly comparable. -/
private def certificateSubject (path : String) : IO (Except String String) := do
  let output ← IO.Process.output {
    cmd := "openssl"
    args := #["x509", "-in", path, "-noout", "-subject", "-nameopt", "RFC2253"] }
  if output.exitCode != 0 then
    return .error s!"openssl could not read the subject of {path}: {output.stderr.trimAscii.toString}"
  let text := output.stdout.trimAscii.toString
  match text.dropPrefix? "subject=" with
  | some subject => return .ok subject.toString
  | none => return .error s!"openssl printed no subject= line for {path}: {text}"

/-- The single `client-subject=<subject>` line the strict peer sends after a successful identity handshake. -/
private def peerClientSubject (bytes : ByteArray) : Except String String := do
  let text ← match String.fromUTF8? bytes with
    | some text => pure text
    | none => throw "the peer's client-subject report was not valid UTF-8"
  match text.splitOn "\n" with
  | [line, ""] =>
      match line.dropPrefix? "client-subject=" with
      | some subject => pure subject.toString
      | none => throw s!"the peer's structured field was not a client-subject line: {line}"
  | lines => throw s!"the peer sent {lines.length} lines instead of one client-subject line"

/-- The first terminal public read result, and how many non-blocking wants were serviced to reach it. A want is
    not a result: the sequence ends only on plaintext, the peer's end, a refusal, or the fuel bound. -/
private inductive FirstRead where
  | data (bytes : ByteArray)
  | eof
  | refused (error : Tls.Error)
  | stuck (reason : String)

/-- Service the already-observed `pending` want and then each following want until the first terminal read
    result, counting the wants serviced. A `.wantRead` moves peer bytes into the session and a `.wantWrite`
    drains the session's output; `fuel` bounds the sequence so a read that never reaches a terminal result
    fails the case instead of running to the driver's deadline. -/
private partial def pumpFirstTerminalRead (session : Tls.Session) (peer : Peer) (inputEnded : Bool)
    (pending : Option Tls.ReadOutcome) (serviced fuel : Nat) : IO (FirstRead × Nat) := do
  if fuel = 0 then
    return (.stuck "the read did not reach a terminal result", serviced)
  match pending with
  | some (.wantWrite) => do
      drainSessionOutput session peer pumpFuel
      pumpFirstTerminalRead session peer inputEnded none (serviced + 1) (fuel - 1)
  | some (.wantRead) => do
      drainSessionOutput session peer pumpFuel
      if inputEnded then
        return (.stuck "the read wants input after the transport ended", serviced + 1)
      match ← peer.recv with
      | some bytes =>
          match ← Tls.Session.feed session bytes with
          | .error error => return (.refused error, serviced + 1)
          | .ok _ => pumpFirstTerminalRead session peer inputEnded none (serviced + 1) (fuel - 1)
      | none => do
          Tls.Session.inputEof session
          pumpFirstTerminalRead session peer true none (serviced + 1) (fuel - 1)
  | some (.data _) => return (.stuck "the pre-feed read returned plaintext instead of a want", serviced)
  | some (.eof) => return (.stuck "the pre-feed read reported an end instead of a want", serviced)
  | none =>
      match ← Tls.Session.read session 1024 with
      | .error error => return (.refused error, serviced)
      | .ok (.data bytes) => return (.data bytes, serviced)
      | .ok (.eof) => return (.eof, serviced)
      | .ok (.wantWrite) => pumpFirstTerminalRead session peer inputEnded (some .wantWrite) serviced (fuel - 1)
      | .ok (.wantRead) => pumpFirstTerminalRead session peer inputEnded (some .wantRead) serviced (fuel - 1)

/-- The case result is one exact line, so the serviced-want count cannot ride on it. A caller that sets
    `SC_TLS_WANT_TRACE` names a path where the count is written; without the variable the count stays in the
    case's failure detail only. -/
private def recordWantCount (serviced : Nat) : IO Unit := do
  match ← IO.getEnv "SC_TLS_WANT_TRACE" with
  | some path => IO.FS.writeFile path s!"S11-mtls serviced {serviced} want(s)\n"
  | none => pure ()

/-- Complete the no-identity TLS 1.3 read sequence: the pre-feed want and each following want are serviced by
    moving bytes through the peer, and the first terminal result must be `clientIdentityRequired`. Returns the
    number of wants serviced so the case can report it. -/
private def finishNoIdentityRead (session : Tls.Session) (peer : Peer) (pending : Tls.ReadOutcome) :
    IO (CaseResult × Nat) := do
  let (terminal, serviced) ← pumpFirstTerminalRead session peer false (some pending) 0 pumpFuel
  match terminal with
  | .refused .clientIdentityRequired => return (.pass, serviced)
  | .refused error =>
      return (.fail s!"after servicing {serviced} want(s) the first terminal read was refused with {describeSessionError error}, expected clientIdentityRequired", serviced)
  | .data _ =>
      return (.fail s!"after servicing {serviced} want(s) the first terminal read returned plaintext, expected clientIdentityRequired", serviced)
  | .eof =>
      return (.fail s!"after servicing {serviced} want(s) the first terminal read reported an end, expected clientIdentityRequired", serviced)
  | .stuck reason =>
      return (.fail s!"the first terminal read was not reached: {reason} ({serviced} want(s) serviced)", serviced)

/-- The first nonempty ciphertext the public handshake produces, so a byte-count control can put its
    ClientHello on the wire without completing the handshake. -/
private partial def firstHandshakeOutput (session : Tls.Session) (fuel : Nat) :
    IO (Except String ByteArray) := do
  if fuel = 0 then
    return .error "the handshake produced no output"
  match ← Tls.Session.handshake session with
  | .error error => return .error s!"the handshake was refused with {describeSessionError error}"
  | .ok .wantOutput => do
      let output ← Tls.Session.takeOutput session
      if output.isEmpty then firstHandshakeOutput session (fuel - 1) else return .ok output
  | .ok .wantInput => do
      let output ← Tls.Session.takeOutput session
      if output.isEmpty then
        return .error "the handshake wanted input before producing its first output"
      else
        return .ok output
  | .ok .complete => do
      let output ← Tls.Session.takeOutput session
      if output.isEmpty then
        return .error "the handshake completed without producing output"
      else
        return .ok output

/-- Every byte the peer sends before it ends the transport, so its byte-count report is read as a whole. -/
private partial def receiveReport (peer : Peer) (received : ByteArray) (fuel : Nat) : IO ByteArray := do
  if fuel = 0 then
    throw (IO.userError "the peer did not end its byte-count report")
  match ← peer.recv with
  | none => pure received
  | some bytes => receiveReport peer (received ++ bytes) (fuel - 1)

/-- The count the byte-count peer reports for the connection it numbered `connection`. -/
private def byteReport (connection : Nat) (bytes : ByteArray) : Except String Nat := do
  let text ← match String.fromUTF8? bytes with
    | some text => pure text
    | none => throw "the peer's byte-count report was not valid UTF-8"
  match (text.trimAscii.toString).splitOn "\n" with
  | [line] =>
      match line.dropPrefix? s!"connection={connection} bytes=" with
      | some count =>
          match count.toString.toNat? with
          | some value => pure value
          | none => throw s!"the peer's connection-{connection} count is not a number: {line}"
      | none =>
          throw s!"the peer's connection-{connection} report was not its labelled field: {line}"
  | lines => throw s!"the peer's connection-{connection} report was not exactly one line: {lines.length}"

/-- S11-incomplete-pair: a certificate without its key and a key without its certificate are each refused as
    `setup` at the public constructor, while a configuration with neither path and one with the complete pair
    both create a session. The controls are what keep a blanket setup refusal from passing. -/
private def caseS11IncompletePair (options : Options) : IO CaseResult := do
  let ca ← match requireValue options.ca "--ca <path to the trusted CA file>" with
    | .ok ca => pure ca
    | .error message => return .fail message
  let (cert, key) ← match requireClientIdentity options with
    | .ok identity => pure identity
    | .error message => return .fail message
  let mut reasons : List String := []
  match ← Tls.Session.new { host := fixtureHost, caFile := some ca, clientCertFile := some cert } with
  | .error .setup => pure ()
  | .error error =>
      reasons := reasons ++
        [s!"a certificate without a key was refused with {describeSessionError error}, expected setup"]
  | .ok session => do
      Tls.Session.free session
      reasons := reasons ++ ["a certificate without a key was accepted"]
  match ← Tls.Session.new { host := fixtureHost, caFile := some ca, clientKeyFile := some key } with
  | .error .setup => pure ()
  | .error error =>
      reasons := reasons ++
        [s!"a key without a certificate was refused with {describeSessionError error}, expected setup"]
  | .ok session => do
      Tls.Session.free session
      reasons := reasons ++ ["a key without a certificate was accepted"]
  match ← Tls.Session.new { host := fixtureHost, caFile := some ca } with
  | .ok session => Tls.Session.free session
  | .error error =>
      reasons := reasons ++ [s!"the no-identity control was refused with {describeSessionError error}"]
  match ← Tls.Session.new
      { host := fixtureHost, caFile := some ca, clientCertFile := some cert, clientKeyFile := some key } with
  | .ok session => Tls.Session.free session
  | .error error =>
      reasons := reasons ++ [s!"the complete-pair control was refused with {describeSessionError error}"]
  if reasons.isEmpty then
    return .pass
  else
    return .fail (joinReasons reasons)

/-- S11-cert-load: a present, nonempty malformed certificate is refused as `clientCertificate`, while the valid
    pair creates a session that is released. -/
private def caseS11CertLoad (options : Options) : IO CaseResult := do
  let ca ← match requireValue options.ca "--ca <path to the trusted CA file>" with
    | .ok ca => pure ca
    | .error message => return .fail message
  let (cert, key) ← match requireClientIdentity options with
    | .ok identity => pure identity
    | .error message => return .fail message
  let badCert ← match requireValue options.badCert "--bad-cert <path to a malformed certificate file>" with
    | .ok path => pure path
    | .error message => return .fail message
  let mut reasons : List String := []
  match ← Tls.Session.new
      { host := fixtureHost, caFile := some ca, clientCertFile := some badCert, clientKeyFile := some key } with
  | .error .clientCertificate => pure ()
  | .error error =>
      reasons := reasons ++
        [s!"a malformed certificate was refused with {describeSessionError error}, expected clientCertificate"]
  | .ok session => do
      Tls.Session.free session
      reasons := reasons ++ ["a malformed certificate was accepted"]
  match ← Tls.Session.new
      { host := fixtureHost, caFile := some ca, clientCertFile := some cert, clientKeyFile := some key } with
  | .ok session => Tls.Session.free session
  | .error error =>
      reasons := reasons ++ [s!"the valid-identity control was refused with {describeSessionError error}"]
  if reasons.isEmpty then
    return .pass
  else
    return .fail (joinReasons reasons)

/-- S11-key-load: a present, nonempty malformed private key is refused as `clientKey`, while the matching valid
    pair creates a session that is released. -/
private def caseS11KeyLoad (options : Options) : IO CaseResult := do
  let ca ← match requireValue options.ca "--ca <path to the trusted CA file>" with
    | .ok ca => pure ca
    | .error message => return .fail message
  let (cert, key) ← match requireClientIdentity options with
    | .ok identity => pure identity
    | .error message => return .fail message
  let badKey ← match requireValue options.badKey "--bad-key <path to a malformed private-key file>" with
    | .ok path => pure path
    | .error message => return .fail message
  let mut reasons : List String := []
  match ← Tls.Session.new
      { host := fixtureHost, caFile := some ca, clientCertFile := some cert, clientKeyFile := some badKey } with
  | .error .clientKey => pure ()
  | .error error =>
      reasons := reasons ++
        [s!"a malformed private key was refused with {describeSessionError error}, expected clientKey"]
  | .ok session => do
      Tls.Session.free session
      reasons := reasons ++ ["a malformed private key was accepted"]
  match ← Tls.Session.new
      { host := fixtureHost, caFile := some ca, clientCertFile := some cert, clientKeyFile := some key } with
  | .ok session => Tls.Session.free session
  | .error error =>
      reasons := reasons ++ [s!"the matching-pair control was refused with {describeSessionError error}"]
  if reasons.isEmpty then
    return .pass
  else
    return .fail (joinReasons reasons)

/-- S11-identity-status: `hasIdentity` is `false` for a session created with neither identity path and `true`
    for one created with the complete pair, with creation required before either query. -/
private def caseS11IdentityStatus (options : Options) : IO CaseResult := do
  let ca ← match requireValue options.ca "--ca <path to the trusted CA file>" with
    | .ok ca => pure ca
    | .error message => return .fail message
  let (cert, key) ← match requireClientIdentity options with
    | .ok identity => pure identity
    | .error message => return .fail message
  let mut reasons : List String := []
  match ← Tls.Session.new { host := fixtureHost, caFile := some ca } with
  | .error error =>
      reasons := reasons ++ [s!"the no-identity session was refused with {describeSessionError error}"]
  | .ok session => do
      let identity ← Tls.Session.hasIdentity session
      Tls.Session.free session
      if identity then
        reasons := reasons ++ ["the no-identity session reported hasIdentity = true"]
  match ← Tls.Session.new
      { host := fixtureHost, caFile := some ca, clientCertFile := some cert, clientKeyFile := some key } with
  | .error error =>
      reasons := reasons ++ [s!"the paired session was refused with {describeSessionError error}"]
  | .ok session => do
      let identity ← Tls.Session.hasIdentity session
      Tls.Session.free session
      if !identity then
        reasons := reasons ++ ["the paired session reported hasIdentity = false"]
  if reasons.isEmpty then
    return .pass
  else
    return .fail (joinReasons reasons)

/-- S11-mtls: three independent branches against the driver's strict peers. The valid-identity branch requires
    the peer's observed subject to equal the subject of the exact certificate path configured in that branch;
    the no-identity TLS 1.3 branch requires `handshake = complete`, then one unpumped public read that only
    wants input or output, and then `clientIdentityRequired` as the first terminal read result once the wants
    are serviced through the peer; the TLS 1.2 branch requires the handshake itself to be the typed `handshake`
    refusal. Each branch contributes its own reason and the case aggregates only after all three ran. -/
private def caseS11Mtls (options : Options) : IO CaseResult := do
  let ca ← match requireValue options.ca "--ca <path to the trusted CA file>" with
    | .ok ca => pure ca
    | .error message => return .fail message
  let (cert, key) ← match requireClientIdentity options with
    | .ok identity => pure identity
    | .error message => return .fail message
  let mut reasons : List String := []
  match ← certificateSubject cert with
  | .error reason => reasons := reasons ++ [reason]
  | .ok expected => do
      let branch ← withPeerPort options.peerPort fun peer => do
        match ← Tls.Session.new
            { host := fixtureHost, caFile := some ca, clientCertFile := some cert, clientKeyFile := some key } with
        | .error error => return .fail s!"setup was refused with {describeSessionError error}"
        | .ok session => do
            try
              match ← pumpSessionHandshake session peer false pumpFuel with
              | .refused error => return .fail s!"the handshake was refused with {describeSessionError error}"
              | .stuck reason => return .fail reason
              | .complete => do
                  let (received, stop) ← readSessionToEnd session peer false ByteArray.empty pumpFuel
                  match stop with
                  | .clean =>
                      match peerClientSubject received with
                      | .error reason => return .fail reason
                      | .ok observed =>
                          if observed = expected then
                            return .pass
                          else
                            return .fail s!"the peer observed subject '{observed}', but the configured certificate at {cert} has subject '{expected}'"
                  | .refused .clientIdentityRequired =>
                      return .fail "the valid identity session was refused as clientIdentityRequired"
                  | .refused error => return .fail s!"the read was refused with {describeSessionError error}"
                  | .stuck reason => return .fail reason
            finally
              Tls.Session.free session
      if branch.ok then
        pure ()
      else
        reasons := reasons ++ [s!"the valid-identity branch: {branch.detail}"]
  let identityRequired ← withPeerPort options.peerPortNoIdentity fun peer => do
    match ← Tls.Session.new { host := fixtureHost, caFile := some ca } with
    | .error error => return .fail s!"setup was refused with {describeSessionError error}"
    | .ok session => do
        try
          match ← pumpSessionHandshake session peer false pumpFuel with
          | .refused error =>
              return .fail s!"the no-identity handshake was refused with {describeSessionError error}, expected complete"
          | .stuck reason => return .fail reason
          | .complete =>
              match ← Tls.Session.read session 1024 with
              | .error error =>
                  return .fail s!"the unpumped read after the completed handshake was refused with {describeSessionError error}, expected wantRead or wantWrite"
              | .ok (.eof) =>
                  return .fail "the unpumped read reported an end before any peer bytes were fed, expected wantRead or wantWrite"
              | .ok (.data _) =>
                  return .fail "the unpumped read returned plaintext before any peer bytes were fed, expected wantRead or wantWrite"
              | .ok (.wantRead) => do
                  let (result, serviced) ← finishNoIdentityRead session peer (.wantRead)
                  recordWantCount serviced
                  return result
              | .ok (.wantWrite) => do
                  let (result, serviced) ← finishNoIdentityRead session peer (.wantWrite)
                  recordWantCount serviced
                  return result
        finally
          Tls.Session.free session
  if identityRequired.ok then
    pure ()
  else
    reasons := reasons ++ [s!"the no-identity TLS 1.3 branch: {identityRequired.detail}"]
  let tls12 ← withPeerPort options.peerPortTls12 fun peer => do
    match ← Tls.Session.new { host := fixtureHost, caFile := some ca } with
    | .error error => return .fail s!"setup was refused with {describeSessionError error}"
    | .ok session => do
        try
          match ← pumpSessionHandshake session peer false pumpFuel with
          | .refused .handshake => return .pass
          | .refused .clientIdentityRequired =>
              return .fail "the TLS 1.2 handshake was misreported as clientIdentityRequired"
          | .refused error =>
              return .fail s!"the TLS 1.2 handshake was refused with {describeSessionError error}, expected handshake"
          | .complete => return .fail "the TLS 1.2 handshake completed without a client identity"
          | .stuck reason => return .fail reason
        finally
          Tls.Session.free session
  if tls12.ok then
    pure ()
  else
    reasons := reasons ++ [s!"the no-identity TLS 1.2 branch: {tls12.detail}"]
  if reasons.isEmpty then
    return .pass
  else
    return .fail (joinReasons reasons)

/-- S11-key-check: a valid certificate with a different valid key is refused as `clientKeyCheck`, and the
    connection opened for that setup carries zero raw bytes. The matching-pair control sends its ClientHello
    through the same byte-count detector in the same run and must report a positive count, so a detector that
    sees nothing in every branch cannot pass this case. -/
private def caseS11KeyCheck (options : Options) : IO CaseResult := do
  let ca ← match requireValue options.ca "--ca <path to the trusted CA file>" with
    | .ok ca => pure ca
    | .error message => return .fail message
  let (cert, key) ← match requireClientIdentity options with
    | .ok identity => pure identity
    | .error message => return .fail message
  let otherKey ← match requireValue options.otherKey "--other-key <path to a different valid private key>" with
    | .ok path => pure path
    | .error message => return .fail message
  let some portText := options.peerPort
    | return .fail "this case needs --peer-port <port of the byte-count peer>"
  let some portNumber := portText.toNat?
    | return .fail s!"--peer-port is not a number: {portText}"
  if portNumber > 65535 then
    return .fail s!"--peer-port is out of range: {portText}"
  let port : UInt16 := UInt16.ofNat portNumber
  let mut reasons : List String := []
  -- Connection 1 exists before the mismatched setup is submitted, so the detector counts every byte that
  -- setup path can put on that connection.
  let mismatchPeer ← connectPeer port
  match ← Tls.Session.new
      { host := fixtureHost, caFile := some ca, clientCertFile := some cert, clientKeyFile := some otherKey } with
  | .error .clientKeyCheck => pure ()
  | .error error =>
      reasons := reasons ++
        [s!"the mismatched certificate/key pair was refused with {describeSessionError error}, expected clientKeyCheck"]
  | .ok session => do
      -- A wrongly accepted setup must still be measured honestly: send exactly what it produces, then release.
      match ← firstHandshakeOutput session 64 with
      | .ok output => mismatchPeer.send output
      | .error _ => pure ()
      Tls.Session.free session
      reasons := reasons ++ ["the mismatched certificate/key pair was accepted"]
  mismatchPeer.shutdown
  let mismatchReport ← receiveReport mismatchPeer ByteArray.empty pumpFuel
  let mismatchCount ← match byteReport 1 mismatchReport with
    | .ok count => pure count
    | .error reason => do
        reasons := reasons ++ [reason]
        pure 0
  if mismatchCount != 0 then
    reasons := reasons ++ [s!"the mismatched setup's connection carried {mismatchCount} raw bytes, expected zero"]
  -- Connection 2 is the same-run positive control: a matching pair sends a ClientHello through this detector.
  let controlPeer ← connectPeer port
  let control : Except String Unit ← match ← Tls.Session.new
      { host := fixtureHost, caFile := some ca, clientCertFile := some cert, clientKeyFile := some key } with
    | .error error => do
        controlPeer.shutdown
        pure (.error s!"the matching-pair control was refused with {describeSessionError error}")
    | .ok session => do
        try
          match ← firstHandshakeOutput session 64 with
          | .error reason => pure (.error reason)
          | .ok output => do
              controlPeer.send output
              controlPeer.shutdown
              pure (.ok ())
        finally
          Tls.Session.free session
  match control with
  | .error reason => do
      -- The control connection is still ended so the peer can finish its two-connection run; its count is
      -- not asserted once the control could not produce its ClientHello.
      reasons := reasons ++ [reason]
  | .ok () => do
      let controlReport ← receiveReport controlPeer ByteArray.empty pumpFuel
      match byteReport 2 controlReport with
      | .error reason => reasons := reasons ++ [reason]
      | .ok count =>
          if count = 0 then
            reasons := reasons ++
              ["the matching-pair control's connection carried zero raw bytes; the detector observed no handshake byte"]
  if reasons.isEmpty then
    return .pass
  else
    return .fail (joinReasons reasons)

/-! ## Post-handshake authentication cases

These cases drive the public `Tls.Session` against the PHA modes of the independent OpenSSL peer. The peer
requests a client identity only after the initial handshake, so the client-side observation is the public
`read` surface and the peer-side observation is the structured plaintext report it sends over that same
connection. -/

/-- The application payload the post-handshake cases send and the peer is configured to expect. -/
private def requireRequest (options : Options) : Except String String :=
  match options.expectedRequest with
  | some request => pure request
  | none => throw "this case needs --request <the application payload>"

/-- Open a public session with the case's trust anchor, the supplied identity pair when this branch configures
    one, and `optIn` post-handshake authentication. `some true` opts in explicitly; `none` builds the default
    configuration, which leaves `postHandshakeAuth` unassigned. -/
private def openPhaSession (options : Options) (identity : Option (String × String))
    (optIn : Option Bool) : IO (Except String Tls.Session) := do
  let ca ← match requireCa options with
    | .ok ca => pure ca
    | .error message => return .error message
  let config : Tls.Config :=
    match optIn with
    | some optIn => { host := fixtureHost, caFile := some ca, postHandshakeAuth := optIn }
    | none => { host := fixtureHost, caFile := some ca }
  let config := match identity with
    | some (cert, key) => { config with clientCertFile := some cert, clientKeyFile := some key }
    | none => config
  match ← Tls.Session.new config with
  | .error error => return .error s!"setup was refused with {describeSessionError error}"
  | .ok session => return .ok session

/-- The peer's report split into its nonempty lines. -/
private def reportLines (bytes : ByteArray) : Except String (List String) := do
  let text ← match String.fromUTF8? bytes with
    | some text => pure text
    | none => throw "the peer's report was not valid UTF-8"
  pure ((text.splitOn "\n").filter (fun line => !line.isEmpty))

/-- One hexadecimal digit's value. -/
private def hexDigit (digit : Char) : Except String Nat :=
  let value := digit.toNat
  if 48 ≤ value && value ≤ 57 then pure (value - 48)
  else if 97 ≤ value && value ≤ 102 then pure (value - 97 + 10)
  else if 65 ≤ value && value ≤ 70 then pure (value - 65 + 10)
  else throw s!"the peer's request report carried a non-hex digit '{digit}'"

/-- Decode a hexadecimal byte string exactly. -/
private partial def decodeHex (text : String) : Except String ByteArray :=
  let rec go (remaining : List Char) (accumulator : ByteArray) : Except String ByteArray :=
    match remaining with
    | [] => pure accumulator
    | high :: low :: rest => do
        let highValue ← hexDigit high
        let lowValue ← hexDigit low
        go rest (accumulator.push (UInt8.ofNat (highValue * 16 + lowValue)))
    | [_] => throw "the peer's request report carried an odd number of hex digits"
  go text.toList ByteArray.empty

/-- Parse the after-data peer's two lines: the exact request bytes it received, in hexadecimal, and the
    RFC 2253 subject of the certificate it verified. -/
private def parseRequestReport (bytes : ByteArray) : Except String (ByteArray × String) := do
  let lines ← reportLines bytes
  match lines with
  | [requestLine, subjectLine] => do
      let hex ← match requestLine.dropPrefix? "request-hex=" with
        | some hex => pure hex.toString
        | none => throw s!"the peer's first report line was not request-hex=<hex>: {requestLine}"
      let request ← decodeHex hex
      let subject ← match subjectLine.dropPrefix? "client-subject=" with
        | some subject => pure subject.toString
        | none => throw s!"the peer's second report line was not client-subject=<subject>: {subjectLine}"
      pure (request, subject)
  | lines =>
      throw s!"the peer sent {lines.length} report line(s), expected request-hex then client-subject"

/-- Read until the peer's `client-subject=<subject>` line arrives, servicing every want the read reports. The
    before-data peer sends that line after it has completed the post-handshake request and before it reads any
    application byte, so the line's arrival is also the client-side proof that the request was serviced. -/
private partial def readSubjectReport (session : Tls.Session) (peer : Peer) (inputEnded : Bool)
    (accumulated : ByteArray) (fuel : Nat) : IO (Except String String) := do
  if fuel = 0 then
    return .error "the peer did not report its subject"
  match ← Tls.Session.read session readChunk.toNat with
  | .error error =>
      return .error s!"the read was refused with {describeSessionError error} before the peer reported its subject"
  | .ok .eof => return .error "the peer ended before reporting its subject"
  | .ok (.data bytes) => do
      drainSessionOutput session peer pumpFuel
      let accumulated := accumulated ++ bytes
      let text ← match String.fromUTF8? accumulated with
        | some text => pure text
        | none => return .error "the peer's subject report was not valid UTF-8"
      match text.splitOn "\n" with
      | line :: _ =>
          match line.dropPrefix? "client-subject=" with
          | some subject => return .ok subject.toString
          | none => return .error s!"the peer's first report line was not client-subject=<subject>: {line}"
      | [] => return .error "the peer sent no subject line"
  | .ok .wantWrite => do
      drainSessionOutput session peer pumpFuel
      readSubjectReport session peer inputEnded accumulated (fuel - 1)
  | .ok .wantRead => do
      drainSessionOutput session peer pumpFuel
      if inputEnded then
        return .error "the read wants input after the transport ended"
      match ← peer.recv with
      | some bytes =>
          match ← Tls.Session.feed session bytes with
          | .error error => return .error s!"the feed was refused with {describeSessionError error}"
          | .ok _ => readSubjectReport session peer inputEnded accumulated (fuel - 1)
      | none => do
          Tls.Session.inputEof session
          readSubjectReport session peer true accumulated (fuel - 1)

/-- S14-after-data: the client sends its request before the peer asks for an identity. The peer compares the
    received bytes with the configured request before it calls `SSL_verify_client_post_handshake`, reports the
    exact received bytes and the subject it verified, and the case binds that report to the request input and to
    the subject of the exact certificate path configured for this session. -/
private def caseS14AfterData (options : Options) : IO CaseResult := do
  let request ← match requireRequest options with
    | .ok request => pure request
    | .error message => return .fail message
  let (cert, key) ← match requireClientIdentity options with
    | .ok identity => pure identity
    | .error message => return .fail message
  let expectedSubject ← match ← certificateSubject cert with
    | .ok subject => pure subject
    | .error reason => return .fail reason
  let requestBytes := request.toUTF8
  withPeer options fun peer => do
    let session ← match ← openPhaSession options (some (cert, key)) (some true) with
      | .ok session => pure session
      | .error message => return .fail message
    try
      match ← pumpSessionHandshake session peer false pumpFuel with
      | .refused error => return .fail s!"the handshake was refused with {describeSessionError error}"
      | .stuck reason => return .fail reason
      | .complete => do
          match ← writeSessionAll session peer requestBytes 0 none pumpFuel with
          | .error reason => return .fail reason
          | .ok none => return .fail "the write accepted no bytes"
          | .ok (some _) => do
              let (received, stop) ← readSessionToEnd session peer false ByteArray.empty pumpFuel
              match stop with
              | .clean =>
                  match parseRequestReport received with
                  | .error reason => return .fail reason
                  | .ok (reportedRequest, reportedSubject) =>
                      if reportedRequest.toList != requestBytes.toList then
                        return .fail
                          s!"the peer received {reportedRequest.size} request bytes that did not match the {requestBytes.size}-byte request exactly"
                      if reportedSubject != expectedSubject then
                        return .fail
                          s!"the peer observed subject '{reportedSubject}', but the configured certificate at {cert} has subject '{expectedSubject}'"
                      return .pass
              | .refused error => return .fail s!"the read was refused with {describeSessionError error}"
              | .stuck reason => return .fail reason
    finally
      Tls.Session.free session

/-- S14-before-data: the peer asks for an identity immediately after the handshake, before any application
    byte. The client services the request through the public read, the peer reports the verified subject, and
    the client then sends the exact request payload and reads back exactly that echo. -/
private def caseS14BeforeData (options : Options) : IO CaseResult := do
  let request ← match requireRequest options with
    | .ok request => pure request
    | .error message => return .fail message
  let (cert, key) ← match requireClientIdentity options with
    | .ok identity => pure identity
    | .error message => return .fail message
  let expectedSubject ← match ← certificateSubject cert with
    | .ok subject => pure subject
    | .error reason => return .fail reason
  let requestBytes := request.toUTF8
  withPeer options fun peer => do
    let session ← match ← openPhaSession options (some (cert, key)) (some true) with
      | .ok session => pure session
      | .error message => return .fail message
    try
      match ← pumpSessionHandshake session peer false pumpFuel with
      | .refused error => return .fail s!"the handshake was refused with {describeSessionError error}"
      | .stuck reason => return .fail reason
      | .complete => do
          match ← readSubjectReport session peer false ByteArray.empty pumpFuel with
          | .error reason => return .fail reason
          | .ok reportedSubject =>
              if reportedSubject != expectedSubject then
                return .fail
                  s!"the peer observed subject '{reportedSubject}', but the configured certificate at {cert} has subject '{expectedSubject}'"
              match ← writeSessionAll session peer requestBytes 0 none pumpFuel with
              | .error reason => return .fail reason
              | .ok none => return .fail "the write accepted no bytes"
              | .ok (some _) => do
                  let (echoed, stop) ← readSessionToEnd session peer false ByteArray.empty pumpFuel
                  match stop with
                  | .clean =>
                      if echoed.toList == requestBytes.toList then
                        return .pass
                      else
                        return .fail
                          s!"the peer echoed {echoed.size} bytes that did not match the {requestBytes.size}-byte request exactly"
                  | .refused error => return .fail s!"the read was refused with {describeSessionError error}"
                  | .stuck reason => return .fail reason
    finally
      Tls.Session.free session

/-- S14-no-identity: an enabled client without an identity is asked for one after the handshake. The public
    read services the wants and its first terminal result is `.clientIdentityRequired`, not a handshake
    refusal. -/
private def caseS14NoIdentity (options : Options) : IO CaseResult := do
  withPeer options fun peer => do
    let session ← match ← openPhaSession options none (some true) with
      | .ok session => pure session
      | .error message => return .fail message
    try
      match ← pumpSessionHandshake session peer false pumpFuel with
      | .refused error =>
          return .fail s!"the no-identity handshake was refused with {describeSessionError error}, expected complete"
      | .stuck reason => return .fail reason
      | .complete =>
          match ← Tls.Session.read session 1024 with
          | .error error =>
              return .fail s!"the first read after the handshake was refused with {describeSessionError error}, expected wantRead or wantWrite"
          | .ok .eof => return .fail "the first read reported an end before the peer's request"
          | .ok (.data _) => return .fail "the first read returned plaintext before the peer's request"
          | .ok .wantRead => do
              let (result, _) ← finishNoIdentityRead session peer .wantRead
              return result
          | .ok .wantWrite => do
              let (result, _) ← finishNoIdentityRead session peer .wantWrite
              return result
    finally
      Tls.Session.free session

/-- S14-opt-out: a default configuration, whose `postHandshakeAuth` is never assigned, advertises no
    post-handshake extension, and the peer's supported request API reports exactly
    `SSL_R_EXTENSION_NOT_RECEIVED`. In the same invocation an enabled client with the configured identity
    explicitly opts in, goes through the same ClientHello detector, and its extension is present, its request
    succeeds, and the verified subject equals the configured certificate's subject. -/
private def caseS14OptOut (options : Options) : IO CaseResult := do
  let (cert, key) ← match requireClientIdentity options with
    | .ok identity => pure identity
    | .error message => return .fail message
  let expectedSubject ← match ← certificateSubject cert with
    | .ok subject => pure subject
    | .error reason => return .fail reason
  let defaultBranch ← withPeerPort options.peerPort fun peer => do
    let session ← match ← openPhaSession options (some (cert, key)) none with
      | .ok session => pure session
      | .error message => return .fail message
    try
      match ← pumpSessionHandshake session peer false pumpFuel with
      | .refused error => return .fail s!"the handshake was refused with {describeSessionError error}"
      | .stuck reason => return .fail reason
      | .complete => do
          let (received, stop) ← readSessionToEnd session peer false ByteArray.empty pumpFuel
          match stop with
          | .clean =>
              match reportLines received with
              | .error reason => return .fail reason
              | .ok lines =>
                  match lines with
                  | [extensionLine, resultLine] =>
                      if extensionLine != "extension=absent" then
                        return .fail s!"the peer observed '{extensionLine}', expected extension=absent"
                      if resultLine != "pha-result=SSL_R_EXTENSION_NOT_RECEIVED" then
                        return .fail s!"the peer's request API reported '{resultLine}', expected pha-result=SSL_R_EXTENSION_NOT_RECEIVED"
                      return .pass
                  | lines =>
                      return .fail
                        s!"the peer reported {lines.length} line(s) for the default-off ClientHello, expected extension and pha-result"
          | .refused error => return .fail s!"the read was refused with {describeSessionError error}"
          | .stuck reason => return .fail reason
    finally
      Tls.Session.free session
  let controlBranch ← withPeerPort options.peerPortPhaControl fun peer => do
    let session ← match ← openPhaSession options (some (cert, key)) (some true) with
      | .ok session => pure session
      | .error message => return .fail message
    try
      match ← pumpSessionHandshake session peer false pumpFuel with
      | .refused error => return .fail s!"the handshake was refused with {describeSessionError error}"
      | .stuck reason => return .fail reason
      | .complete => do
          let (received, stop) ← readSessionToEnd session peer false ByteArray.empty pumpFuel
          match stop with
          | .clean =>
              match reportLines received with
              | .error reason => return .fail reason
              | .ok lines =>
                  match lines with
                  | [extensionLine, resultLine, subjectLine] =>
                      if extensionLine != "extension=present" then
                        return .fail s!"the enabled client's peer observed '{extensionLine}', expected extension=present"
                      if resultLine != "pha-result=ok" then
                        return .fail s!"the enabled client's request API reported '{resultLine}', expected pha-result=ok"
                      match subjectLine.dropPrefix? "client-subject=" with
                      | some subject =>
                          if subject.toString != expectedSubject then
                            return .fail
                              s!"the enabled client's peer observed subject '{subject}', but the configured certificate at {cert} has subject '{expectedSubject}'"
                          return .pass
                      | none => return .fail s!"the peer's third line was not client-subject=<subject>: {subjectLine}"
                  | lines =>
                      return .fail
                        s!"the enabled client's peer reported {lines.length} line(s), expected extension, pha-result, and client-subject"
          | .refused error => return .fail s!"the read was refused with {describeSessionError error}"
          | .stuck reason => return .fail reason
    finally
      Tls.Session.free session
  let mut reasons : List String := []
  if !defaultBranch.ok then
    reasons := reasons ++ [s!"the default-off branch: {defaultBranch.detail}"]
  if !controlBranch.ok then
    reasons := reasons ++ [s!"the enabled control branch: {controlBranch.detail}"]
  if reasons.isEmpty then
    return .pass
  else
    return .fail (joinReasons reasons)

/-! ## Platform trust store cases

The driver chooses the platform store through `SSL_CERT_FILE` and `SSL_CERT_DIR`, the variables OpenSSL reads,
and starts the echo peer with a leaf the suite CA issued. A session here sets no `caFile` unless a case says so,
so the platform store alone decides whether the peer verifies. Each case first checks the environment it was
given, so a driver that forgot to set it cannot produce a pass. -/

/-- A handshake to the peer with no `caFile`, or with `ca` when given, through the public session. -/
private def sessionHandshakeWith (peer : Peer) (ca : Option String) : IO (Except String Unit) := do
  match ← Tls.Session.new { host := fixtureHost, caFile := ca } with
  | .error error => return .error s!"setup was refused with {describeSessionError error}"
  | .ok session =>
      try
        match ← pumpSessionHandshake session peer false pumpFuel with
        | .complete => return .ok ()
        | .refused error => return .error s!"the handshake was refused with {describeSessionError error}"
        | .stuck reason => return .error reason
      finally
        Tls.Session.free session

/-- S15-env-store: the platform store named by the environment verifies the peer with no `caFile`. The driver
    passes `SSL_CERT_FILE` or `SSL_CERT_DIR` naming the suite CA; the case requires one of them to be set, so the
    pass cannot come from a fallback bundle, which never holds the suite CA. -/
private def caseS15EnvStore (options : Options) : IO CaseResult := do
  let file ← IO.getEnv "SSL_CERT_FILE"
  let dir ← IO.getEnv "SSL_CERT_DIR"
  if file.isNone && dir.isNone then
    return .fail "the driver set neither SSL_CERT_FILE nor SSL_CERT_DIR"
  withPeer options fun peer => do
    match ← sessionHandshakeWith peer none with
    | .ok () => return .pass
    | .error reason => return .fail s!"with no caFile: {reason}"

/-- S15-no-store and S15-unusable-store: `SSL_CERT_FILE` and `SSL_CERT_DIR` name no usable store, either because
    nothing exists at the paths or, with `pathsExist`, because both name a file that holds no certificate and is
    no directory. A session with no `caFile` is refused as `setup` before any handshake byte, instead of being
    created and then refusing every peer as `untrustedCa`; the same-run control adds `--ca` and completes
    against the same peer, because an explicit file stands alone. -/
private def caseS15NoStore (options : Options) (pathsExist : Bool) : IO CaseResult := do
  let ca ← match requireCa options with
    | .ok ca => pure ca
    | .error message => return .fail message
  for name in ["SSL_CERT_FILE", "SSL_CERT_DIR"] do
    let some value ← IO.getEnv name
      | return .fail s!"the driver did not set {name}"
    if (← (System.FilePath.mk value).pathExists) != pathsExist then
      return .fail s!"{name}={value}: the case needs a path that {if pathsExist then "exists" else "is absent"}"
  let mut reasons : List String := []
  match ← Tls.Session.new { host := fixtureHost } with
  | .error .setup => pure ()
  | .error error =>
      let observed := describeSessionError error
      reasons := reasons ++ [s!"with no store and no caFile, setup refused with {observed}, expected setup"]
  | .ok session => do
      Tls.Session.free session
      reasons := reasons ++ ["with no store and no caFile, setup created a session"]
  let control ← withPeer options fun peer => do
    match ← sessionHandshakeWith peer (some ca) with
    | .ok () => return .pass
    | .error reason => return .fail s!"the --ca control: {reason}"
  if !control.ok then
    reasons := reasons ++ [control.detail]
  if reasons.isEmpty then
    return .pass
  else
    return .fail (joinReasons reasons)

/-- S16-fallback: with `SSL_CERT_FILE` and `SSL_CERT_DIR` unset and the binary's compiled-in default file
    suppressed, the distribution bundle is the only file store OpenSSL can add. The driver redirects the bundle
    path to the suite CA and records that it did, so a completed handshake is a verified one through that
    fallback. The payload the caller writes is echoed byte for byte, binding the peer's response to the exact
    input. -/
private def caseS16Fallback (options : Options) : IO CaseResult := do
  for name in ["SSL_CERT_FILE", "SSL_CERT_DIR"] do
    if (← IO.getEnv name).isSome then
      return .fail s!"the driver left {name} set"
  withPeer options fun peer => do
    match ← Tls.Session.new { host := fixtureHost } with
    | .error error => return .fail s!"setup was refused with {describeSessionError error}"
    | .ok session =>
        try
          match ← pumpSessionHandshake session peer false pumpFuel with
          | .refused error => return .fail s!"the handshake was refused with {describeSessionError error}"
          | .stuck reason => return .fail reason
          | .complete =>
              match ← writeSessionAll session peer orderedPayload 0 none pumpFuel with
              | .error reason => return .fail reason
              | .ok none => return .fail "the write accepted no bytes"
              | .ok (some _) =>
                  match ← Tls.Session.shutdown session with
                  | .queued => do
                      drainSessionOutput session peer pumpFuel
                      let (received, stop) ← readSessionToEnd session peer false ByteArray.empty pumpFuel
                      match stop with
                      | .clean =>
                          if received.toList == orderedPayload.toList then
                            return .pass
                          else
                            return .fail s!"the peer echoed {received.size} bytes that did not match the {orderedPayload.size}-byte payload in order"
                      | .refused error => return .fail s!"the read was refused with {describeSessionError error}"
                      | .stuck reason => return .fail reason
                  | outcome =>
                      return .fail s!"the shutdown reported {describeSessionShutdown outcome}, expected queued"
        finally
          Tls.Session.free session

private def runCase (options : Options) : IO CaseResult := do
  if options.caseName == "C1" then
    caseVerified options fixtureHost
  else if options.caseName == "C2" then
    caseRefusal options .untrustedCa
  else if options.caseName == "C2-trusted" then
    caseVerified options fixtureHost
  else if options.caseName == "C3" then
    caseRefusal options .hostnameMismatch
  else if options.caseName == "C3-name-match" then
    caseVerified options differentNameHost
  else if options.caseName == "C4" then
    caseRefusal options .protocolVersion
  else if options.caseName == "C4-compatible" then
    caseVerified options fixtureHost
  else if options.caseName == "C5" then
    caseC5 options
  else if options.caseName == "C6-h2" then
    caseAlpn options (some "h2")
  else if options.caseName == "C6-none" then
    caseAlpn options none
  else if options.caseName == "C6-validation" then
    caseC6Validation options
  else if options.caseName == "C7-close" then
    caseEnd options true
  else if options.caseName == "C7-truncated" then
    caseEnd options false
  else if options.caseName == "C8" then
    caseC8 options
  else if options.caseName == "S6-stall" then
    caseS6Stall options
  else if options.caseName == "S7-write-order" then
    caseS7WriteOrder options
  else if options.caseName == "S9-session" then
    caseS9Session options
  else if options.caseName == "S10-close" then
    caseS10Close options
  else if options.caseName == "S10-refused" then
    caseS10Refused options
  else if options.caseName == "S12-abandon" then
    caseS12Abandon options
  else if options.caseName == "S13-alert" then
    caseS13Alert options
  else if options.caseName == "S13-buffered" then
    caseS13Buffered options
  else if options.caseName == "S13-idle" then
    caseS13Idle options
  else if options.caseName == "S13-abort" then
    caseS13Abort options
  else if options.caseName == "S13-other-alert" then
    caseS13OtherAlert options
  else if options.caseName == "S13-record" then
    caseS13Record options
  else if options.caseName == "S13-released" then
    caseS13Released options
  else if options.caseName == "S13-abandoned" then
    caseS13Abandoned options
  else if options.caseName == "S11-incomplete-pair" then
    caseS11IncompletePair options
  else if options.caseName == "S11-cert-load" then
    caseS11CertLoad options
  else if options.caseName == "S11-key-load" then
    caseS11KeyLoad options
  else if options.caseName == "S11-identity-status" then
    caseS11IdentityStatus options
  else if options.caseName == "S11-key-check" then
    caseS11KeyCheck options
  else if options.caseName == "S11-mtls" then
    caseS11Mtls options
  else if options.caseName == "S14-after-data" then
    caseS14AfterData options
  else if options.caseName == "S14-before-data" then
    caseS14BeforeData options
  else if options.caseName == "S14-no-identity" then
    caseS14NoIdentity options
  else if options.caseName == "S14-opt-out" then
    caseS14OptOut options
  else if options.caseName == "S15-env-file" || options.caseName == "S15-env-dir" then
    caseS15EnvStore options
  else if options.caseName == "S15-no-store" then
    caseS15NoStore options (pathsExist := false)
  else if options.caseName == "S15-unusable-store" then
    caseS15NoStore options (pathsExist := true)
  else if options.caseName == "S16-fallback" then
    caseS16Fallback options
  else
    return .fail s!"unknown case {options.caseName}"

/-- The driver a bare invocation hands off to: the repository's `tests/suite/run.sh`, found from the current
    directory or, when the launcher starts elsewhere, three directories above the executable. -/
private def suiteDriver : IO (Option System.FilePath) := do
  let relative : System.FilePath := "tests/suite/run.sh"
  if ← relative.pathExists then
    return some relative
  let executable ← IO.appPath
  let some binDir := executable.parent | return none
  let some buildDir := binDir.parent | return none
  let some lakeDir := buildDir.parent | return none
  let some root := lakeDir.parent | return none
  let candidate := root.join "tests" |>.join "suite" |>.join "run.sh"
  if ← candidate.pathExists then
    return some candidate
  else
    return none

def main (args : List String) : IO UInt32 := do
  if args.isEmpty then
    match ← suiteDriver with
    | some script =>
        let child ← IO.Process.spawn { cmd := "bash", args := #[script.toString] }
        child.wait
    | none => do
        IO.eprintln "tls-contract: tests/suite/run.sh is missing"
        pure 2
  else
    match parseOptions args {} with
    | .error message => do
        IO.eprintln s!"tls-contract: {message}"
        pure 2
    | .ok options => do
        let result ← try
            runCase options
          catch error =>
            pure (.fail s!"the case could not run: {error}")
        if result.ok then
          IO.println s!"{options.caseName} ok"
          pure 0
        else
          IO.println s!"{options.caseName} FAIL: {result.detail}"
          pure 1
