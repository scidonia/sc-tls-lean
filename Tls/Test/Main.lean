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
before the handshake. `alpn` is a comma-separated list of protocol identifiers offered for the session, used
verbatim; the empty string offers no extension. The entry points take C strings, so the suite treats a host, CA
path, or ALPN list carrying an embedded NUL byte as a configuration error the bridge must refuse as `setup`
rather than silently truncate. -/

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
  deriving BEq, Repr

/-- One handshake step: the session is established, or it needs input, or it produced output to send. -/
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
opaque sctlsNew (host : @& String) (caFile : @& Option String) (alpnCsv : @& String) :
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

/-- The two directions of the peer connection. `recv` returns `none` once the peer has ended the transport. -/
private structure Peer where
  send : ByteArray → IO Unit
  recv : IO (Option ByteArray)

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
  }

/-- Run `body` against the peer the driver started on `--peer-port`. The connection stays open until the process
    exits; no shutdown is sent here. -/
private def withPeer (options : Options) (body : Peer → IO CaseResult) : IO CaseResult := do
  let some portText := options.peerPort
    | return .fail "this case needs --peer-port <port of the peer>"
  let some portNumber := portText.toNat?
    | return .fail s!"--peer-port is not a number: {portText}"
  if portNumber > 65535 then
    return .fail s!"--peer-port is out of range: {portText}"
  let port : UInt16 := UInt16.ofNat portNumber
  let peer ← connectPeer port
  body peer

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
    match ← sctlsNew host (some ca) "" with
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
    match ← sctlsNew fixtureHost (some ca) "" with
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
  match ← sctlsNew fixtureHost (some path) "" with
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
  match ← sctlsNew fixtureHost (some ca) "" with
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
    match ← sctlsNew fixtureHost (some ca) offered with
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
    match ← sctlsNew fixtureHost (some ca) "" with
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
  match ← sctlsNew fixtureHost (some ca) "h2,http/1.1" with
  | .error error => return some s!"create with ALPN was refused with {error.describe}"
  | .ok session => do
      sctlsFree session
      match ← sctlsNew fixtureHost (some ca) "" with
      | .error error => return some s!"create without ALPN was refused with {error.describe}"
      | .ok session => do
          sctlsFree session
          leakCycles ca (cycles - 1)

/-- Require that creating a session with these settings is refused as `setup`, naming the value in any other
    outcome. -/
private def expectSetupRefusal (host : String) (ca : Option String) (alpn : String)
    (what : String) : IO (Option String) := do
  match ← sctlsNew host ca alpn with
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
  match ← sctlsNew fixtureHost (some ca) "" with
  | .error error => return .fail s!"setup refused the ordinary host with {error.describe}"
  | .ok session => sctlsFree session
  match ← sctlsNew fixtureHost (some ca) "h2,http/1.1" with
  | .error error => return .fail s!"setup refused a valid ALPN list with {error.describe}"
  | .ok session => sctlsFree session
  match ← leakCycles ca 64 with
  | some reason => return .fail reason
  | none => pure ()
  let unreadable_refusal ← match options.caUnreadable with
    | none => pure none
    | some unreadable =>
        match ← sctlsNew fixtureHost (some unreadable) "" with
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
