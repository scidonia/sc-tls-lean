/-
  The server session conformance driver: the public `Tls.Server` record session against an independent
  OpenSSL client peer over loopback.

  This module is the test-only carrier. It opens a loopback listener, writes the bound `127.0.0.1:<port>`
  line to its readiness file, accepts the peer connections the runner starts, and moves ciphertext between
  the socket and the public `Tls.Server` session. The library under test owns no socket and stays free of
  any runtime import; the socket here belongs to the test only.

  A `--case` invocation prints exactly one line on standard output, `<case> ok` or
  `<case> FAIL: <reason>`, and exits zero only when the case passed. Standard error stays empty. The
  cases cover context setup refusals, ALPN selection and policy, fail-closed client-certificate
  verification, application records and chunking, write-half shutdown and truncation, transparent
  KeyUpdate, ticket and resumption suppression, TLS 1.3 only and malformed ClientHello refusals,
  accessors and the failure peek, post-release errors, context reuse and lifetime, concurrent
  sharing of one context across dedicated OS threads, and the library import boundary.
-/

import Std.Async.TCP
import Std.Async.Timer
import Std.Sync.Barrier
import Tls.Server

open Std.Async
open Std.Async.TCP
open Std.Net

private abbrev SContext := Tls.Server.Context
private abbrev SSession := Tls.Server.Session
private abbrev SError := Tls.Server.Error
private abbrev SConfig := Tls.Server.Config

private structure Options where
  caseName : String := ""
  readyFile : Option String := none
  repoRoot : Option String := none
  ca : Option String := none
  caAbsent : Option String := none
  caUnusable : Option String := none
  serverCert : Option String := none
  serverKey : Option String := none
  serverAbsentCert : Option String := none
  serverAbsentKey : Option String := none
  serverUnreadableCert : Option String := none
  serverUnreadableKey : Option String := none
  otherKey : Option String := none
  badServerCert : Option String := none
  badServerKey : Option String := none
  clientSubject : Option String := none
  alertExpectations : Array Nat := #[]
  evidenceFile : Option String := none

private structure RefusalRow where
  what : String
  cfg : SConfig
  expected : SError

private structure CaseResult where
  ok : Bool
  detail : String

private def CaseResult.pass : CaseResult := { ok := true, detail := "" }

private def CaseResult.fail (detail : String) : CaseResult := { ok := false, detail := detail }

private def containsSubstring (text needle : String) : Bool :=
  (text.splitOn needle).length > 1

private def fail (message : String) : IO α :=
  throw (IO.userError message)

private def check (condition : Bool) (reason : String) : IO Unit :=
  unless condition do fail reason

private def describeAlert : Option UInt8 → String
  | none => "none"
  | some code => s!"some {code.toNat}"

private def describeTlsError : Tls.Error → String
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

private def describeError : SError → String
  | .refused error alert => s!"refused({describeTlsError error}, {describeAlert alert})"
  | .serverCertificate => "serverCertificate"
  | .serverKey => "serverKey"
  | .serverKeyCheck => "serverKeyCheck"
  | .noCommonAlpn alert => s!"noCommonAlpn({describeAlert alert})"
  | .peerCertificateRequired alert => s!"peerCertificateRequired({describeAlert alert})"
  | .peerCertificateUntrusted alert => s!"peerCertificateUntrusted({describeAlert alert})"
  | .peerCertificateInvalid alert => s!"peerCertificateInvalid({describeAlert alert})"
  | .peerCertificateExpired alert => s!"peerCertificateExpired({describeAlert alert})"
  | .writeAfterShutdown => "writeAfterShutdown"

private def describeHandshakeStep : Tls.HandshakeStep → String
  | .complete => "complete"
  | .wantInput => "wantInput"
  | .wantOutput => "wantOutput"

private def describeReadOutcome : Tls.ReadOutcome → String
  | .data bytes => s!"data({bytes.size})"
  | .eof => "eof"
  | .wantRead => "wantRead"
  | .wantWrite => "wantWrite"

private def describeWriteOutcome : Tls.WriteOutcome → String
  | .written bytes => s!"written({bytes.toNat})"
  | .wantRead => "wantRead"
  | .wantWrite => "wantWrite"

private def describeShutdown : Tls.ShutdownOutcome → String
  | .queued => "queued"
  | .wantRead => "wantRead"
  | .wantWrite => "wantWrite"
  | .refused => "refused"

private def hexChar (value : Nat) : Char :=
  if value < 10 then Char.ofNat (48 + value) else Char.ofNat (87 + value)

private def encodeHex (bytes : ByteArray) : String :=
  String.ofList (bytes.toList.flatMap (fun byte =>
    let value := byte.toNat
    [hexChar (value / 16), hexChar (value % 16)]))

private def byteArrayEq (a b : ByteArray) : Bool := a.toList == b.toList

private def patternByte (index : Nat) : UInt8 :=
  UInt8.ofNat ((index * 31 + 7) % 256)

private def patternPayload (size : Nat) : ByteArray :=
  ByteArray.mk ((List.range size).map patternByte).toArray

private def seededPatternByte (index seed : Nat) : UInt8 :=
  UInt8.ofNat ((index * 31 + 7 + seed * 131) % 256)

private def seededPatternPayload (size seed : Nat) : ByteArray :=
  ByteArray.mk ((List.range size).map (fun index => seededPatternByte index seed)).toArray

private def alpnNoCommonRecord : ByteArray :=
  ByteArray.mk #[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x78]

private def malformedRecord : ByteArray :=
  ByteArray.mk #[0x16, 0x03, 0x03, 0x00, 0x04, 0x42, 0x00, 0x00, 0x00]

/-! ## Argument parsing -/

private partial def parseNatList (parts : List String) (acc : Array Nat) : Except String (Array Nat) := do
  match parts with
  | [] => pure acc
  | part :: rest =>
      match part.trimAscii.toString.toNat? with
      | some value => parseNatList rest (acc.push value)
      | none => throw s!"invalid alert code {part}"

private partial def parseOptions (args : List String) (options : Options) :
    Except String Options := do
  match args with
  | [] =>
      if options.caseName.isEmpty then
        throw "missing --case <name>"
      else
        pure options
  | flag :: rest =>
      let (value, rest) ← match rest with
        | value :: tail => pure (value, tail)
        | [] => throw s!"{flag} needs a value"
      if flag == "--case" then
        parseOptions rest { options with caseName := value }
      else if flag == "--ready-file" then
        parseOptions rest { options with readyFile := some value }
      else if flag == "--repo-root" then
        parseOptions rest { options with repoRoot := some value }
      else if flag == "--ca" then
        parseOptions rest { options with ca := some value }
      else if flag == "--ca-absent" then
        parseOptions rest { options with caAbsent := some value }
      else if flag == "--ca-unusable" then
        parseOptions rest { options with caUnusable := some value }
      else if flag == "--server-cert" then
        parseOptions rest { options with serverCert := some value }
      else if flag == "--server-key" then
        parseOptions rest { options with serverKey := some value }
      else if flag == "--server-absent-cert" then
        parseOptions rest { options with serverAbsentCert := some value }
      else if flag == "--server-absent-key" then
        parseOptions rest { options with serverAbsentKey := some value }
      else if flag == "--server-unreadable-cert" then
        parseOptions rest { options with serverUnreadableCert := some value }
      else if flag == "--server-unreadable-key" then
        parseOptions rest { options with serverUnreadableKey := some value }
      else if flag == "--other-key" then
        parseOptions rest { options with otherKey := some value }
      else if flag == "--bad-server-cert" then
        parseOptions rest { options with badServerCert := some value }
      else if flag == "--bad-server-key" then
        parseOptions rest { options with badServerKey := some value }
      else if flag == "--client-subject" then
        parseOptions rest { options with clientSubject := some value }
      else if flag == "--alert-expectations" then
        match parseNatList (value.splitOn ",") #[] with
        | .error message => throw message
        | .ok alerts => parseOptions rest { options with alertExpectations := alerts }
      else if flag == "--evidence-file" then
        parseOptions rest { options with evidenceFile := some value }
      else
        throw s!"unknown argument {flag}"

private def requireStringIO (value : Option String) (what : String) : IO String := do
  let some value := value
    | fail s!"this case needs {what}"
  pure value

private def requireAlertExpectation (options : Options) (index : Nat) : IO UInt8 := do
  match options.alertExpectations[index]? with
  | some code =>
      if code <= 255 then pure (UInt8.ofNat code)
      else fail s!"alert code {code} is out of range"
  | none => fail "this case needs --alert-expectations <codes>"

/-! ## Loopback carrier -/

private structure Conn where
  socket : Std.Async.TCP.Socket.Client

private def peerDeadline : Std.Time.Millisecond.Offset := 15000

private def acceptBounded (server : Std.Async.TCP.Socket.Server) : IO Conn := do
  let attempt : Async (Option (Option Std.Async.TCP.Socket.Client)) := do
    let client ← Std.Async.TCP.Socket.Server.accept server
    pure (some (some client))
  let expiry : Async (Option (Option Std.Async.TCP.Socket.Client)) := do
    Std.Async.sleep peerDeadline
    pure none
  match ← (Async.race attempt expiry).block with
  | some (some client) => pure { socket := client }
  | _ => fail "the peer did not connect before the deadline"

private def recvBounded (conn : Conn) (max : UInt64) : IO (Option ByteArray) := do
  let attempt : Async (Option (Option ByteArray)) := do
    let bytes ← Std.Async.TCP.Socket.Client.recv? conn.socket max
    pure (some bytes)
  let expiry : Async (Option (Option ByteArray)) := do
    Std.Async.sleep peerDeadline
    pure none
  match ← (Async.race attempt expiry).block with
  | some bytes => pure bytes
  | none => fail "the peer sent nothing before the deadline"

private def sendBounded (conn : Conn) (bytes : ByteArray) : IO Unit := do
  if bytes.isEmpty then pure ()
  else do
    let attempt : Async (Option Unit) := do
      Std.Async.TCP.Socket.Client.send conn.socket bytes
      pure (some ())
    let expiry : Async (Option Unit) := do
      Std.Async.sleep peerDeadline
      pure none
    match ← (Async.race attempt expiry).block with
    | some _ => pure ()
    | none => fail "the peer did not accept bytes before the deadline"

private def shutdownBounded (conn : Conn) : IO Unit := do
  let attempt : Async (Option Unit) := do
    Std.Async.TCP.Socket.Client.shutdown conn.socket
    pure (some ())
  let expiry : Async (Option Unit) := do
    Std.Async.sleep peerDeadline
    pure none
  match ← (Async.race attempt expiry).block with
  | some _ => pure ()
  | none => fail "the peer connection did not close before the deadline"

private def closeConn (conn : Conn) : IO Unit := do
  try shutdownBounded conn catch _ => pure ()

private def openListener (options : Options) : IO Std.Async.TCP.Socket.Server := do
  let server ← Std.Async.TCP.Socket.Server.mk
  let address : SocketAddress :=
    .v4 { addr := Std.Net.IPv4Addr.ofParts 127 0 0 1, port := 0 }
  Std.Async.TCP.Socket.Server.bind server address
  Std.Async.TCP.Socket.Server.listen server 64
  let bound ← server.native.getSockName
  let port ← match bound with
    | .v4 value => pure value.port
    | .v6 _ => fail "the loopback listener bound an IPv6 address"
  let some readyFile := options.readyFile
    | fail "missing --ready-file"
  IO.FS.writeFile readyFile s!"127.0.0.1:{port.toNat}\n"
  pure server

/-! ## Session pumping -/

private inductive HandshakeResult where
  | complete (output : ByteArray)
  | refused (error : SError) (output : ByteArray)
  | stuck (reason : String)

private partial def drainCollect (session : SSession) (conn : Conn) (fuel : Nat) : IO ByteArray := do
  if fuel = 0 then fail "the session kept producing ciphertext"
  let bytes ← Tls.Server.Session.takeOutput session
  if bytes.isEmpty then
    pure ByteArray.empty
  else do
    sendBounded conn bytes
    let rest ← drainCollect session conn (fuel - 1)
    pure (ByteArray.append bytes rest)

private partial def pumpHandshake (session : SSession) (conn : Conn)
    (inputEnded : Bool) (fuel : Nat) : IO HandshakeResult := do
  if fuel = 0 then
    pure (.stuck "the handshake did not complete")
  else
    match ← Tls.Server.Session.handshake session with
    | .error error => do
        let output ← drainCollect session conn 64
        pure (.refused error output)
    | .ok .complete => do
        let output ← drainCollect session conn 64
        pure (.complete output)
    | .ok .wantOutput => do
        let _ ← drainCollect session conn 64
        pumpHandshake session conn inputEnded (fuel - 1)
    | .ok .wantInput => do
        let _ ← drainCollect session conn 64
        if inputEnded then
          pure (.stuck "the handshake wants input after the transport ended")
        else
          match ← recvBounded conn 65536 with
          | some bytes =>
              match ← Tls.Server.Session.feed session bytes with
              | .error error => do
                  let output ← drainCollect session conn 64
                  pure (.refused error output)
              | .ok _ => do
                  let _ ← drainCollect session conn 64
                  pumpHandshake session conn false (fuel - 1)
          | none => do
              Tls.Server.Session.inputEof session
              pumpHandshake session conn true (fuel - 1)

private def chunkSizeAt (index : Nat) : UInt64 :=
  match index % 3 with
  | 0 => 1
  | 1 => 2
  | _ => 3

private partial def pumpHandshakeChunked (session : SSession) (conn : Conn)
    (chunkIndex : Nat) (inputEnded : Bool) (fuel : Nat) : IO HandshakeResult := do
  if fuel = 0 then
    pure (.stuck "the chunked handshake did not complete")
  else
    match ← Tls.Server.Session.handshake session with
    | .error error => do
        let output ← drainCollect session conn 64
        pure (.refused error output)
    | .ok .complete => do
        let output ← drainCollect session conn 64
        pure (.complete output)
    | .ok .wantOutput => do
        let _ ← drainCollect session conn 64
        pumpHandshakeChunked session conn chunkIndex inputEnded (fuel - 1)
    | .ok .wantInput => do
        let _ ← drainCollect session conn 64
        if inputEnded then
          pure (.stuck "the chunked handshake wants input after the transport ended")
        else
          match ← recvBounded conn (chunkSizeAt chunkIndex) with
          | some bytes =>
              match ← Tls.Server.Session.feed session bytes with
              | .error error => do
                  let output ← drainCollect session conn 64
                  pure (.refused error output)
              | .ok _ => do
                  let _ ← drainCollect session conn 64
                  pumpHandshakeChunked session conn (chunkIndex + 1) false (fuel - 1)
          | none => do
              Tls.Server.Session.inputEof session
              pumpHandshakeChunked session conn chunkIndex true (fuel - 1)

private def requireCompleteHandshake (session : SSession) (conn : Conn) (what : String) : IO Unit := do
  match ← pumpHandshake session conn false 65536 with
  | .complete _ => pure ()
  | .refused error _ => fail s!"{what}: the handshake was refused with {describeError error}"
  | .stuck reason => fail s!"{what}: {reason}"

private def expectHandshakeError (result : HandshakeResult) (expected : SError)
    (what : String) : IO ByteArray := do
  match result with
  | .refused error output =>
      if error == expected then
        pure output
      else
        fail s!"{what}: the handshake was refused with {describeError error}, expected {describeError expected}"
  | .complete _ => fail s!"{what}: the handshake completed, expected {describeError expected}"
  | .stuck reason => fail s!"{what}: {reason}"

private def expectHandshakeRefusedCauseAlert (result : HandshakeResult)
    (causes : List Tls.Error) (alert : UInt8) (what : String) : IO ByteArray := do
  match result with
  | .refused error output =>
      match error with
      | .refused cause gotAlert =>
          if causes.contains cause && gotAlert == some alert then
            pure output
          else
            fail s!"{what}: refused {describeError error}, expected cause in handshake/record with alert {alert.toNat}"
      | other => fail s!"{what}: refused {describeError other}, expected a refused cause with alert {alert.toNat}"
  | .complete _ => fail s!"{what}: the handshake completed, expected a refusal with alert {alert.toNat}"
  | .stuck reason => fail s!"{what}: {reason}"

private inductive ReadAttempt where
  | data (bytes : ByteArray)
  | eof
  | refused (error : SError)
  | stuck (reason : String)

private def describeReadAttempt : ReadAttempt → String
  | .data bytes => s!"data({bytes.size})"
  | .eof => "eof"
  | .refused error => s!"refused({describeError error})"
  | .stuck reason => s!"stuck({reason})"

private partial def readAttempt (session : SSession) (conn : Conn) (max : Nat)
    (inputEnded : Bool) (fuel : Nat) : IO ReadAttempt := do
  if fuel = 0 then
    pure (.stuck "the read did not reach a result")
  else
    match ← Tls.Server.Session.read session max with
    | .error error => do
        let _ ← drainCollect session conn 64
        pure (.refused error)
    | .ok (.data bytes) => do
        let _ ← drainCollect session conn 64
        pure (.data bytes)
    | .ok .eof => do
        let _ ← drainCollect session conn 64
        pure .eof
    | .ok .wantWrite => do
        let _ ← drainCollect session conn 64
        readAttempt session conn max inputEnded (fuel - 1)
    | .ok .wantRead => do
        let _ ← drainCollect session conn 64
        if inputEnded then
          pure (.stuck "the read wants input after the transport ended")
        else
          match ← recvBounded conn 65536 with
          | some bytes =>
              match ← Tls.Server.Session.feed session bytes with
              | .error error => pure (.refused error)
              | .ok _ => do
                  let _ ← drainCollect session conn 64
                  readAttempt session conn max false (fuel - 1)
          | none => do
              Tls.Server.Session.inputEof session
              readAttempt session conn max true (fuel - 1)

private partial def readAttemptChunked (session : SSession) (conn : Conn) (max : Nat)
    (chunkIndex : Nat) (inputEnded : Bool) (fuel : Nat) : IO ReadAttempt := do
  if fuel = 0 then
    pure (.stuck "the chunked read did not reach a result")
  else
    match ← Tls.Server.Session.read session max with
    | .error error => do
        let _ ← drainCollect session conn 64
        pure (.refused error)
    | .ok (.data bytes) => do
        let _ ← drainCollect session conn 64
        pure (.data bytes)
    | .ok .eof => do
        let _ ← drainCollect session conn 64
        pure .eof
    | .ok .wantWrite => do
        let _ ← drainCollect session conn 64
        readAttemptChunked session conn max chunkIndex inputEnded (fuel - 1)
    | .ok .wantRead => do
        let _ ← drainCollect session conn 64
        if inputEnded then
          pure (.stuck "the chunked read wants input after the transport ended")
        else
          match ← recvBounded conn (chunkSizeAt chunkIndex) with
          | some bytes =>
              match ← Tls.Server.Session.feed session bytes with
              | .error error => pure (.refused error)
              | .ok _ => do
                  let _ ← drainCollect session conn 64
                  readAttemptChunked session conn max (chunkIndex + 1) false (fuel - 1)
          | none => do
              Tls.Server.Session.inputEof session
              readAttemptChunked session conn max chunkIndex true (fuel - 1)

private partial def readUntilEnd (session : SSession) (conn : Conn) (acc : ByteArray)
    (inputEnded : Bool) (fuel : Nat) : IO (ByteArray × ReadAttempt) := do
  if fuel = 0 then
    pure (acc, .stuck "the read did not reach an end")
  else
    match ← readAttempt session conn 16384 inputEnded 65536 with
    | .data bytes =>
        readUntilEnd session conn (ByteArray.append acc bytes) inputEnded (fuel - 1)
    | terminal => pure (acc, terminal)

private partial def writeAllShort (session : SSession) (conn : Conn) (bytes : ByteArray)
    (offset : USize) (short : Bool) (inputEnded : Bool) (fuel : Nat) :
    IO (Except String Bool) := do
  if offset ≥ bytes.size.toUSize then
    pure (.ok short)
  else if fuel = 0 then
    pure (.error "the write did not accept the buffer")
  else
    match ← Tls.Server.Session.write session bytes offset with
    | .error error => do
        let _ ← drainCollect session conn 64
        pure (.error (describeError error))
    | .ok (.written count) => do
        let _ ← drainCollect session conn 64
        let remaining := bytes.size.toUSize - offset
        let short := short || count < remaining
        if count == 0 then
          pure (.error "the write accepted no bytes")
        else
          writeAllShort session conn bytes (offset + count) short inputEnded (fuel - 1)
    | .ok .wantWrite => do
        let _ ← drainCollect session conn 64
        writeAllShort session conn bytes offset short inputEnded (fuel - 1)
    | .ok .wantRead => do
        let _ ← drainCollect session conn 64
        if inputEnded then
          pure (.error "the write wants input after the transport ended")
        else
          match ← recvBounded conn 65536 with
          | some chunk =>
              match ← Tls.Server.Session.feed session chunk with
              | .error error => pure (.error (describeError error))
              | .ok _ => do
                  let _ ← drainCollect session conn 64
                  writeAllShort session conn bytes offset short false (fuel - 1)
          | none => do
              Tls.Server.Session.inputEof session
              writeAllShort session conn bytes offset short true (fuel - 1)

private def writeAllOrFail (session : SSession) (conn : Conn) (bytes : ByteArray)
    (what : String) (requireShort : Bool) : IO Unit := do
  match ← writeAllShort session conn bytes 0 false false 4096 with
  | .ok short =>
      if requireShort && !short then
        fail s!"{what}: the write accepted the whole payload without a short write"
  | .error reason => fail s!"{what}: the write failed: {reason}"

private partial def feedUntilEof (session : SSession) (conn : Conn) (fuel : Nat) : IO Unit := do
  if fuel = 0 then
    fail "the peer did not end its transport"
  else
    match ← recvBounded conn 65536 with
    | some bytes =>
        match ← Tls.Server.Session.feed session bytes with
        | .error error => fail s!"feeding received bytes was refused with {describeError error}"
        | .ok _ => do
            let _ ← drainCollect session conn 64
            feedUntilEof session conn (fuel - 1)
    | none => Tls.Server.Session.inputEof session

private partial def recvAtLeast (conn : Conn) (needed : Nat) (acc : ByteArray)
    (fuel : Nat) : IO ByteArray := do
  if acc.size ≥ needed then
    pure acc
  else if fuel = 0 then
    fail s!"the peer sent fewer than {needed} bytes"
  else
    match ← recvBounded conn 65536 with
    | some bytes => recvAtLeast conn needed (ByteArray.append acc bytes) (fuel - 1)
    | none => fail s!"the transport ended after {acc.size} of {needed} bytes"

private def requireNoOutput (session : SSession) (what : String) : IO Unit := do
  let bytes ← Tls.Server.Session.takeOutput session
  if !bytes.isEmpty then
    fail s!"{what}: the session queued {bytes.size} unexpected byte(s)"

private def requireNoAlpn (session : SSession) (what : String) : IO Unit := do
  match ← Tls.Server.Session.selectedAlpn session with
  | none => pure ()
  | some protocol => fail s!"{what}: selectedAlpn was some {protocol}, expected none"

private def requireAlpn (session : SSession) (expected : String) (what : String) : IO Unit := do
  match ← Tls.Server.Session.selectedAlpn session with
  | some protocol =>
      if protocol == expected then pure ()
      else fail s!"{what}: selectedAlpn was {protocol}, expected {expected}"
  | none => fail s!"{what}: selectedAlpn was none, expected {expected}"

private def requireNoSubject (session : SSession) (what : String) : IO Unit := do
  match ← Tls.Server.Session.peerSubject? session with
  | none => pure ()
  | some subject => fail s!"{what}: peerSubject? was some {subject}, expected none"

private def requireSubject (session : SSession) (expected : String) (what : String) : IO Unit := do
  match ← Tls.Server.Session.peerSubject? session with
  | some subject =>
      if subject == expected then pure ()
      else fail s!"{what}: peerSubject? was {subject}, expected {expected}"
  | none => fail s!"{what}: peerSubject? was none, expected {expected}"

private def expectNoFailure (session : SSession) (what : String) : IO Unit := do
  match ← Tls.Server.Session.failure? session with
  | none => pure ()
  | some error => fail s!"{what}: failure? reported {describeError error}, expected none"

private def expectFailure (session : SSession) (expected : SError) (what : String) : IO Unit := do
  match ← Tls.Server.Session.failure? session with
  | some error =>
      if error == expected then pure ()
      else fail s!"{what}: failure? reported {describeError error}, expected {describeError expected}"
  | none => fail s!"{what}: failure? reported none, expected {describeError expected}"

private def expectOutcome (outcome : Tls.ShutdownOutcome) (expected : Tls.ShutdownOutcome)
    (what : String) : IO Unit :=
  if outcome == expected then pure ()
  else fail s!"{what}: shutdown reported {describeShutdown outcome}, expected {describeShutdown expected}"

private def closeCleanly (session : SSession) (conn : Conn) (what : String) : IO Unit := do
  let outcome ← Tls.Server.Session.shutdown session
  expectOutcome outcome .queued s!"{what} clean close"
  let _ ← drainCollect session conn 64
  let (_, terminal) ← readUntilEnd session conn ByteArray.empty false 2048
  match terminal with
  | .eof => pure ()
  | .data _ => fail s!"{what}: the read returned data after close_notify"
  | .refused error => fail s!"{what}: the clean close read was refused with {describeError error}"
  | .stuck reason => fail s!"{what}: {reason}"

private def requireContext (cfg : SConfig) (what : String) : IO SContext := do
  match ← Tls.Server.Context.new cfg with
  | .ok context => pure context
  | .error error => fail s!"{what}: Context.new refused with {describeError error}"

private def requireSession (ctx : SContext) (what : String) : IO SSession := do
  match ← Tls.Server.Session.new ctx with
  | .ok session => pure session
  | .error error => fail s!"{what}: Session.new refused with {describeError error}"

private def expectContextRefusal (cfg : SConfig) (expected : SError) (what : String) : IO Unit := do
  match ← Tls.Server.Context.new cfg with
  | .error error =>
      if error == expected then
        pure ()
      else
        fail s!"{what}: Context.new refused with {describeError error}, expected {describeError expected}"
  | .ok context => do
      Tls.Server.Context.free context
      fail s!"{what}: Context.new succeeded, expected {describeError expected}"

private def runHandshakeControl (server : Std.Async.TCP.Socket.Server) (ctx : SContext)
    (expectedAlpn : Option String) (what : String) : IO Unit := do
  let conn ← acceptBounded server
  try
    let session ← requireSession ctx what
    try
      requireCompleteHandshake session conn what
      match expectedAlpn with
      | some protocol => requireAlpn session protocol what
      | none => requireNoAlpn session what
      requireNoOutput session s!"{what} after handshake completion"
      closeCleanly session conn what
    finally
      Tls.Server.Session.free session
  finally
    closeConn conn

private def runAlpnHandshakeControl (server : Std.Async.TCP.Socket.Server)
    (cfg : SConfig) (expectedAlpn : Option String) (what : String) : IO Unit := do
  let ctx ← requireContext cfg what
  try
    runHandshakeControl server ctx expectedAlpn what
  finally
    Tls.Server.Context.free ctx

private def runSubjectHandshakeControl (server : Std.Async.TCP.Socket.Server)
    (cfg : SConfig) (expectedAlpn : String) (expectedSubject : String) (what : String) : IO Unit := do
  let ctx ← requireContext cfg what
  try
    let conn ← acceptBounded server
    try
      let session ← requireSession ctx what
      try
        requireCompleteHandshake session conn what
        requireAlpn session expectedAlpn what
        requireSubject session expectedSubject what
        requireNoOutput session s!"{what} after handshake completion"
        closeCleanly session conn what
      finally
        Tls.Server.Session.free session
    finally
      closeConn conn
  finally
    Tls.Server.Context.free ctx

private def runRefusalHandshake (server : Std.Async.TCP.Socket.Server) (cfg : SConfig)
    (expected : SError) (what : String) : IO ByteArray := do
  let ctx ← requireContext cfg what
  try
    let conn ← acceptBounded server
    try
      let session ← requireSession ctx what
      try
        let result ← pumpHandshake session conn false 65536
        let output ← expectHandshakeError result expected what
        requireNoAlpn session s!"{what} after refusal"
        requireNoSubject session s!"{what} after refusal"
        pure output
      finally
        Tls.Server.Session.free session
    finally
      closeConn conn
  finally
    Tls.Server.Context.free ctx

private def expectIOErrorNaming (what needle : String) (action : IO α) : IO Unit := do
  let raised : Option String ← try
      let _ ← action
      pure none
    catch error =>
      pure (some (toString error))
  match raised with
  | none => fail s!"{what} returned normally; expected an IO.Error naming {needle}"
  | some message =>
      if containsSubstring message needle && containsSubstring message "already freed" then
        pure ()
      else
        fail s!"{what} failed with '{message}', which does not name {needle} and the release"

private def baseConfig (serverCert serverKey : String) : SConfig :=
  { serverCertFile := serverCert
    serverKeyFile := serverKey
    alpn := #["h2"]
    alpnPolicy := .require }

private def mtlsConfig (serverCert serverKey ca : String) : SConfig :=
  { baseConfig serverCert serverKey with requireClientCert := true, caFile := some ca }

/-! ## V1 — context setup -/

private def caseV1SetupPath (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let ca ← requireStringIO options.ca "--ca"
  let base := baseConfig serverCert serverKey
  let overlong := String.ofList (List.replicate 256 'a')
  let rows : Array RefusalRow := #[
    { what := "empty server certificate", cfg := { base with serverCertFile := "" },
      expected := .refused .setup none },
    { what := "NUL server certificate", cfg := { base with serverCertFile := "srv\x00.crt" },
      expected := .refused .setup none },
    { what := "empty server key", cfg := { base with serverKeyFile := "" },
      expected := .refused .setup none },
    { what := "NUL server key", cfg := { base with serverKeyFile := "srv\x00.key" },
      expected := .refused .setup none },
    { what := "empty CA path", cfg := { base with requireClientCert := true, caFile := some "" },
      expected := .refused .setup none },
    { what := "NUL CA path", cfg := { base with requireClientCert := true, caFile := some "ca\x00.crt" },
      expected := .refused .setup none },
    { what := "CA path without client authentication", cfg := { base with caFile := some ca },
      expected := .refused .setup none },
    { what := "empty ALPN entry", cfg := { base with alpn := #[""] },
      expected := .refused .setup none },
    { what := "comma ALPN entry", cfg := { base with alpn := #["h2,x"] },
      expected := .refused .setup none },
    { what := "NUL ALPN entry", cfg := { base with alpn := #["h2\x00x"] },
      expected := .refused .setup none },
    { what := "overlong ALPN entry", cfg := { base with alpn := #[overlong] },
      expected := .refused .setup none },
    { what := "empty ALPN under require", cfg := { base with alpn := #[] },
      expected := .refused .setup none }
  ]
  for row in rows do
    let conn ← acceptBounded server
    try
      expectContextRefusal row.cfg row.expected s!"V1-setup-path {row.what}"
    finally
      closeConn conn
  runAlpnHandshakeControl server base (some "h2") "V1-setup-path complete-pair control"
  runAlpnHandshakeControl server (mtlsConfig serverCert serverKey ca) (some "h2")
    "V1-setup-path client-auth control"

private def caseV1CertLoad (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let absent ← requireStringIO options.serverAbsentCert "--server-absent-cert"
  let unreadable ← requireStringIO options.serverUnreadableCert "--server-unreadable-cert"
  let malformed ← requireStringIO options.badServerCert "--bad-server-cert"
  let base := baseConfig serverCert serverKey
  let rows : Array (String × String) := #[
    ("absent certificate", absent),
    ("unreadable certificate", unreadable),
    ("malformed certificate", malformed)
  ]
  for row in rows do
    let conn ← acceptBounded server
    try
      expectContextRefusal { base with serverCertFile := row.2 } .serverCertificate
        s!"V1-cert-load {row.1}"
    finally
      closeConn conn
  runAlpnHandshakeControl server base (some "h2") "V1-cert-load complete-pair control"

private def caseV1KeyLoad (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let absent ← requireStringIO options.serverAbsentKey "--server-absent-key"
  let unreadable ← requireStringIO options.serverUnreadableKey "--server-unreadable-key"
  let malformed ← requireStringIO options.badServerKey "--bad-server-key"
  let base := baseConfig serverCert serverKey
  let rows : Array (String × String) := #[
    ("absent key", absent),
    ("unreadable key", unreadable),
    ("malformed key", malformed)
  ]
  for row in rows do
    let conn ← acceptBounded server
    try
      expectContextRefusal { base with serverKeyFile := row.2 } .serverKey
        s!"V1-key-load {row.1}"
    finally
      closeConn conn
  runAlpnHandshakeControl server base (some "h2") "V1-key-load complete-pair control"

private def caseV1KeyCheck (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let otherKey ← requireStringIO options.otherKey "--other-key"
  let base := baseConfig serverCert serverKey
  let conn ← acceptBounded server
  try
    expectContextRefusal { base with serverKeyFile := otherKey } .serverKeyCheck
      "V1-key-check mismatched key"
  finally
    closeConn conn
  runAlpnHandshakeControl server base (some "h2") "V1-key-check matching-pair control"

private def caseV1Trust (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let ca ← requireStringIO options.ca "--ca"
  let caAbsent ← requireStringIO options.caAbsent "--ca-absent"
  let caUnusable ← requireStringIO options.caUnusable "--ca-unusable"
  let clientSubject ← requireStringIO options.clientSubject "--client-subject"
  let base := baseConfig serverCert serverKey
  let rows : Array RefusalRow := #[
    { what := "absent CA path with client auth",
      cfg := { base with requireClientCert := true, caFile := some caAbsent },
      expected := .refused .setup none },
    { what := "unloadable CA with client auth",
      cfg := { base with requireClientCert := true, caFile := some caUnusable },
      expected := .refused .caFile none },
    { what := "no trust store with client auth",
      cfg := { base with requireClientCert := true },
      expected := .refused .setup none }
  ]
  for row in rows do
    let conn ← acceptBounded server
    try
      expectContextRefusal row.cfg row.expected s!"V1-trust {row.what}"
    finally
      closeConn conn
  runSubjectHandshakeControl server (mtlsConfig serverCert serverKey ca) "h2" clientSubject
    "V1-trust loadable-CA client-auth control"
  runAlpnHandshakeControl server base (some "h2") "V1-trust no-client-auth no-store control"

/-! ## V2 — ALPN -/

private def caseV2Preference (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let base := baseConfig serverCert serverKey
  runAlpnHandshakeControl server { base with alpn := #["h2", "http/1.1"] } (some "h2")
    "V2-preference server order h2,http/1.1 with client order http/1.1,h2"
  runAlpnHandshakeControl server { base with alpn := #["http/1.1", "h2"] } (some "http/1.1")
    "V2-preference server order http/1.1,h2 with client order h2,http/1.1"
  runAlpnHandshakeControl server { base with alpn := #["spdy/3", "h2", "http/1.1"] } (some "spdy/3")
    "V2-preference server order spdy/3,h2,http/1.1 with client order http/1.1,spdy/3"

private def caseV2NoCommon (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let base := baseConfig serverCert serverKey
  let _ ← runRefusalHandshake server base (.noCommonAlpn (some 120)) "V2-no-common refusal"
  runAlpnHandshakeControl server base (some "h2") "V2-no-common control"

private def caseV2AllowNone (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let base := { baseConfig serverCert serverKey with alpnPolicy := .allowNone }
  runAlpnHandshakeControl server base none "V2-allow-none absent ALPN"
  runAlpnHandshakeControl server { base with alpn := #[] } none "V2-allow-none empty ALPN list absent ALPN"
  let _ ← runRefusalHandshake server { base with alpn := #[] } (.noCommonAlpn (some 120))
    "V2-allow-none empty ALPN list with offered protocol"
  runAlpnHandshakeControl server base (some "h2") "V2-allow-none common ALPN control"

private def caseV2RequireMissing (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let base := baseConfig serverCert serverKey
  let output ← runRefusalHandshake server base (.noCommonAlpn (some 120))
    "V2-require-missing refusal"
  check (byteArrayEq output alpnNoCommonRecord)
    s!"V2-require-missing: drained output was {encodeHex output}, expected 15030300020278"
  runAlpnHandshakeControl server base (some "h2") "V2-require-missing control"

private def runRawAlpnRefusal (server : Std.Async.TCP.Socket.Server) (cfg : SConfig)
    (expected : SError) (expectedOutput : Option ByteArray) (what : String) : IO Unit := do
  let ctx ← requireContext cfg what
  try
    let conn ← acceptBounded server
    try
      let session ← requireSession ctx what
      try
        let result ← pumpHandshake session conn false 65536
        let output ← expectHandshakeError result expected what
        match expectedOutput with
        | some wanted =>
            if !byteArrayEq output wanted then
              fail s!"{what}: drained output was {encodeHex output}, expected {encodeHex wanted}"
        | none => pure ()
        requireNoAlpn session s!"{what} after refusal"
      finally
        Tls.Server.Session.free session
    finally
      closeConn conn
  finally
    Tls.Server.Context.free ctx

private def caseV2PresentEmpty (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let base := baseConfig serverCert serverKey
  let allowNone := { base with alpnPolicy := .allowNone }
  runRawAlpnRefusal server allowNone (.refused .handshake (some 50)) none
    "V2-present-empty zero-length under allowNone"
  runRawAlpnRefusal server base (.noCommonAlpn (some 120)) (some alpnNoCommonRecord)
    "V2-present-empty zero-length under require"
  runRawAlpnRefusal server allowNone (.refused .handshake (some 50)) none
    "V2-present-empty empty list under allowNone"
  runRawAlpnRefusal server base (.noCommonAlpn (some 120)) (some alpnNoCommonRecord)
    "V2-present-empty empty list under require"
  runAlpnHandshakeControl server base (some "h2") "V2-present-empty valid control"

private def caseV2Malformed (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let base := baseConfig serverCert serverKey
  let allowNone := { base with alpnPolicy := .allowNone }
  runRawAlpnRefusal server allowNone (.refused .handshake (some 50)) none
    "V2-malformed list under allowNone"
  runRawAlpnRefusal server base (.refused .handshake (some 50)) none
    "V2-malformed list under require"
  runAlpnHandshakeControl server base (some "h2") "V2-malformed valid control"

/-! ## V3 — client-certificate verification -/

private def v3RefusalPair (options : Options) (server : Std.Async.TCP.Socket.Server)
    (what : String) (expected : SError) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let ca ← requireStringIO options.ca "--ca"
  let clientSubject ← requireStringIO options.clientSubject "--client-subject"
  let ctx ← requireContext (mtlsConfig serverCert serverKey ca) what
  try
    let conn ← acceptBounded server
    try
      let session ← requireSession ctx what
      try
        let result ← pumpHandshake session conn false 65536
        let _ ← expectHandshakeError result expected what
        requireNoSubject session s!"{what} after refusal"
        requireNoAlpn session s!"{what} after refusal"
      finally
        Tls.Server.Session.free session
    finally
      closeConn conn
    let controlConn ← acceptBounded server
    try
      let session ← requireSession ctx s!"{what} trusted control"
      try
        requireCompleteHandshake session controlConn s!"{what} trusted control"
        requireSubject session clientSubject s!"{what} trusted control"
        requireAlpn session "h2" s!"{what} trusted control"
        closeCleanly session controlConn s!"{what} trusted control"
      finally
        Tls.Server.Session.free session
    finally
      closeConn controlConn
  finally
    Tls.Server.Context.free ctx

private def caseV3Trusted (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let ca ← requireStringIO options.ca "--ca"
  let clientSubject ← requireStringIO options.clientSubject "--client-subject"
  let ctx ← requireContext (mtlsConfig serverCert serverKey ca) "V3-trusted"
  try
    let conn ← acceptBounded server
    try
      let session ← requireSession ctx "V3-trusted"
      try
        requireNoAlpn session "V3-trusted before completion"
        requireNoSubject session "V3-trusted before completion"
        requireCompleteHandshake session conn "V3-trusted"
        requireAlpn session "h2" "V3-trusted"
        requireSubject session clientSubject "V3-trusted"
        requireNoOutput session "V3-trusted after completion"
        closeCleanly session conn "V3-trusted"
      finally
        Tls.Server.Session.free session
    finally
      closeConn conn
  finally
    Tls.Server.Context.free ctx

private def caseV3Missing (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit :=
  v3RefusalPair options server "V3-missing" (.peerCertificateRequired (some 116))

private def caseV3Untrusted (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit :=
  v3RefusalPair options server "V3-untrusted" (.peerCertificateUntrusted (some 48))

private def caseV3Expired (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit :=
  v3RefusalPair options server "V3-expired" (.peerCertificateExpired (some 45))

private def caseV3NotYetValid (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit :=
  v3RefusalPair options server "V3-not-yet-valid" (.peerCertificateExpired (some 42))

private def caseV3Tampered (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit :=
  v3RefusalPair options server "V3-tampered" (.peerCertificateInvalid (some 51))

private def caseV3Malformed (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let alert ← requireAlertExpectation options 0
  v3RefusalPair options server "V3-malformed" (.peerCertificateInvalid (some alert))

/-! ## V4 and V5 — records and chunking -/

private partial def readPatternPayload (session : SSession) (conn : Conn) (expectedSize : Nat)
    (maxFor : Nat → Nat) (received : ByteArray) (shortRead : Bool)
    (iteration : Nat) (fuel : Nat) : IO (ByteArray × Bool) := do
  if received.size ≥ expectedSize then
    pure (received, shortRead)
  else if fuel = 0 then
    fail s!"the read stopped after {received.size} of {expectedSize} bytes"
  else
    let max := maxFor iteration
    match ← readAttempt session conn max false 65536 with
    | .data bytes =>
        if bytes.isEmpty then
          fail "a read returned an empty plaintext chunk"
        else if bytes.size > max then
          fail s!"a read with max {max} returned {bytes.size} bytes"
        else
          let shortRead := shortRead || bytes.size < max
          readPatternPayload session conn expectedSize maxFor
            (ByteArray.append received bytes) shortRead (iteration + 1) (fuel - 1)
    | .eof => fail s!"the read reached eof after {received.size} of {expectedSize} bytes"
    | .refused error => fail s!"the read was refused with {describeError error}"
    | .stuck reason => fail reason

private partial def readPatternPayloadChunked (session : SSession) (conn : Conn)
    (expectedSize : Nat) (received : ByteArray) (iteration : Nat) (fuel : Nat) :
    IO (ByteArray × Bool) := do
  if received.size ≥ expectedSize then
    pure (received, true)
  else if fuel = 0 then
    fail s!"the chunked read stopped after {received.size} of {expectedSize} bytes"
  else
    let max := 128
    match ← readAttemptChunked session conn max (iteration * 3) false 65536 with
    | .data bytes =>
        if bytes.isEmpty then
          fail "a chunked read returned an empty plaintext chunk"
        else if bytes.size > max then
          fail s!"a chunked read with max {max} returned {bytes.size} bytes"
        else
          readPatternPayloadChunked session conn expectedSize
            (ByteArray.append received bytes) (iteration + 1) (fuel - 1)
    | .eof => fail s!"the chunked read reached eof after {received.size} of {expectedSize} bytes"
    | .refused error => fail s!"the chunked read was refused with {describeError error}"
    | .stuck reason => fail reason

private def v4ReadMax (iteration : Nat) : Nat :=
  match iteration with
  | 0 => 100
  | 1 => 1000
  | _ => 16384

private def caseV4Records (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let ctx ← requireContext (baseConfig serverCert serverKey) "V4-records"
  try
    let conn ← acceptBounded server
    try
      let session ← requireSession ctx "V4-records"
      try
        requireCompleteHandshake session conn "V4-records"
        requireNoOutput session "V4-records after handshake completion"
        let expected := patternPayload 40000
        let (received, shortRead) ← readPatternPayload session conn 40000 v4ReadMax
          ByteArray.empty false 0 4096
        check shortRead "V4-records: no short read was observed while reading chunks"
        if !byteArrayEq received expected then
          fail s!"V4-records: received {received.size} bytes that did not match the 40000-byte payload in order"
        writeAllOrFail session conn received "V4-records" true
        closeCleanly session conn "V4-records"
      finally
        Tls.Server.Session.free session
    finally
      closeConn conn
  finally
    Tls.Server.Context.free ctx

private def caseV5Chunked (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let ctx ← requireContext (baseConfig serverCert serverKey) "V5-chunked"
  try
    let expected := patternPayload 512
    -- Chunked feed and small-chunk draining.
    let received1 ← do
      let conn1 ← acceptBounded server
      try
        let session1 ← requireSession ctx "V5-chunked chunked session"
        try
          match ← pumpHandshakeChunked session1 conn1 0 false 200000 with
          | .complete _ => pure ()
          | .refused error _ => fail s!"V5-chunked: chunked handshake refused with {describeError error}"
          | .stuck reason => fail s!"V5-chunked: {reason}"
          requireAlpn session1 "h2" "V5-chunked chunked session"
          requireNoOutput session1 "V5-chunked chunked session after completion"
          let (received1, _) ← readPatternPayloadChunked session1 conn1 512 ByteArray.empty 0 4096
          if !byteArrayEq received1 expected then
            fail "V5-chunked: the chunked session received bytes that did not match the 512-byte payload"
          writeAllOrFail session1 conn1 received1 "V5-chunked chunked session" false
          closeCleanly session1 conn1 "V5-chunked chunked session"
          pure received1
        finally
          Tls.Server.Session.free session1
      finally
        closeConn conn1
    -- Whole-feed control.
    let conn2 ← acceptBounded server
    try
      let session2 ← requireSession ctx "V5-chunked whole session"
      try
        requireCompleteHandshake session2 conn2 "V5-chunked whole session"
        requireAlpn session2 "h2" "V5-chunked whole session"
        requireNoOutput session2 "V5-chunked whole session after completion"
        let (received2, _) ← readPatternPayload session2 conn2 512 (fun _ => 512)
          ByteArray.empty false 0 4096
        if !byteArrayEq received2 expected then
          fail "V5-chunked: the whole-feed control received bytes that did not match the 512-byte payload"
        if !byteArrayEq received1 expected then
          fail "V5-chunked: the chunked and whole-feed outcomes differed"
        writeAllOrFail session2 conn2 received2 "V5-chunked whole session" false
        closeCleanly session2 conn2 "V5-chunked whole session"
      finally
        Tls.Server.Session.free session2
    finally
      closeConn conn2
  finally
    Tls.Server.Context.free ctx

/-! ## V6 — shutdown, close, and truncation -/

private def caseV6Close (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let ctx ← requireContext (baseConfig serverCert serverKey) "V6-close"
  try
    let conn ← acceptBounded server
    try
      let session ← requireSession ctx "V6-close"
      try
        requireCompleteHandshake session conn "V6-close"
        writeAllOrFail session conn "go".toUTF8 "V6-close trigger" false
        let payloadRecord ← recvAtLeast conn 31 ByteArray.empty 1024
        match ← Tls.Server.Session.feed session payloadRecord with
        | .error error => fail s!"V6-close: feeding peer plaintext was refused with {describeError error}"
        | .ok _ => pure ()
        let _ ← drainCollect session conn 64
        let outcome ← Tls.Server.Session.shutdown session
        expectOutcome outcome .queued "V6-close"
        let closeOutput ← drainCollect session conn 64
        check (!closeOutput.isEmpty) "V6-close: shutdown queued no close_notify bytes"
        let first ← readAttempt session conn 1024 false 1024
        match first with
        | .data bytes =>
            if !byteArrayEq bytes "peer-data".toUTF8 then
              fail s!"V6-close: the buffered plaintext read was {encodeHex bytes}, expected peer-data"
        | .eof => fail "V6-close: the read stopped before the buffered peer plaintext"
        | .refused error => fail s!"V6-close: the buffered plaintext read refused with {describeError error}"
        | .stuck reason => fail s!"V6-close: {reason}"
        let (_, terminal) ← readUntilEnd session conn ByteArray.empty false 2048
        match terminal with
        | .eof => pure ()
        | .refused error => fail s!"V6-close: the peer close read refused with {describeError error}"
        | .stuck reason => fail s!"V6-close: {reason}"
        | .data _ => fail "V6-close: the read returned data after the peer close_notify"
      finally
        Tls.Server.Session.free session
    finally
      closeConn conn
  finally
    Tls.Server.Context.free ctx

private def caseV6WriteAfterShutdown (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let ctx ← requireContext (baseConfig serverCert serverKey) "V6-write-after-shutdown"
  try
    let conn ← acceptBounded server
    try
      let session ← requireSession ctx "V6-write-after-shutdown"
      try
        requireCompleteHandshake session conn "V6-write-after-shutdown"
        let before := "before".toUTF8
        writeAllOrFail session conn before "V6-write-after-shutdown pre-shutdown" false
        let outcome ← Tls.Server.Session.shutdown session
        expectOutcome outcome .queued "V6-write-after-shutdown"
        let _ ← drainCollect session conn 64
        let after := "after".toUTF8
        match ← Tls.Server.Session.write session after 0 with
        | .error .writeAfterShutdown => pure ()
        | .error error => fail s!"V6-write-after-shutdown: offset 0 write refused with {describeError error}"
        | .ok result => fail s!"V6-write-after-shutdown: offset 0 write returned {describeWriteOutcome result}"
        let _ ← drainCollect session conn 64
        match ← Tls.Server.Session.write session after after.size.toUSize with
        | .error .writeAfterShutdown => pure ()
        | .error error => fail s!"V6-write-after-shutdown: end-offset write refused with {describeError error}"
        | .ok result => fail s!"V6-write-after-shutdown: end-offset write returned {describeWriteOutcome result}"
        requireNoOutput session "V6-write-after-shutdown after refused writes"
        match ← Tls.Server.Session.feed session ByteArray.empty with
        | .ok _ => pure ()
        | .error error => fail s!"V6-write-after-shutdown: feed after shutdown refused with {describeError error}"
        let (_, terminal) ← readUntilEnd session conn ByteArray.empty false 2048
        match terminal with
        | .eof => pure ()
        | .refused error => fail s!"V6-write-after-shutdown: read after shutdown refused with {describeError error}"
        | .stuck reason => fail s!"V6-write-after-shutdown: {reason}"
        | .data _ => fail "V6-write-after-shutdown: read returned data after the peer close"
        let retried ← Tls.Server.Session.shutdown session
        expectOutcome retried .queued "V6-write-after-shutdown retried"
        let _ ← drainCollect session conn 64
      finally
        Tls.Server.Session.free session
    finally
      closeConn conn
  finally
    Tls.Server.Context.free ctx

private def caseV6Truncated (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let ctx ← requireContext (baseConfig serverCert serverKey) "V6-truncated"
  try
    let conn ← acceptBounded server
    try
      let session ← requireSession ctx "V6-truncated"
      try
        requireCompleteHandshake session conn "V6-truncated"
        feedUntilEof session conn 2048
        expectNoFailure session "V6-truncated after inputEof"
        let (received, terminal) ← readUntilEnd session conn ByteArray.empty true 2048
        if !byteArrayEq received "peer-data".toUTF8 then
          fail s!"V6-truncated: received plaintext {encodeHex received}, expected peer-data"
        match terminal with
        | .eof => fail "V6-truncated: the read reported a clean eof without close_notify"
        | .refused error =>
            match error with
            | .refused .truncated _ => pure ()
            | other => fail s!"V6-truncated: the read refused with {describeError other}, expected truncated"
        | .data _ => fail "V6-truncated: the read did not reach a terminal refusal"
        | .stuck reason => fail s!"V6-truncated: {reason}"
        let pending ← drainCollect session conn 64
        if !pending.isEmpty then
          check (pending.size == 24 && pending.get! 0 == 0x17)
            s!"V6-truncated: the drained pending alert was {pending.size} bytes ({encodeHex pending})"
      finally
        Tls.Server.Session.free session
    finally
      closeConn conn
    -- Same-run clean-close affirmative control on the same read detector.
    let controlConn ← acceptBounded server
    try
      let control ← requireSession ctx "V6-truncated clean-close control"
      try
        requireCompleteHandshake control controlConn "V6-truncated clean-close control"
        let (controlData, controlTerminal) ← readUntilEnd control controlConn ByteArray.empty false 2048
        check controlData.isEmpty
          s!"V6-truncated clean-close control: read returned {controlData.size} unexpected byte(s)"
        match controlTerminal with
        | .eof => pure ()
        | .refused error =>
            fail s!"V6-truncated clean-close control: read refused with {describeError error}, expected eof"
        | .data _ => fail "V6-truncated clean-close control: read stopped with data instead of eof"
        | .stuck reason => fail s!"V6-truncated clean-close control: {reason}"
        let outcome ← Tls.Server.Session.shutdown control
        expectOutcome outcome .queued "V6-truncated clean-close control"
        let _ ← drainCollect control controlConn 64
      finally
        Tls.Server.Session.free control
    finally
      closeConn controlConn
  finally
    Tls.Server.Context.free ctx

private def caseV6ShutdownIncomplete (options : Options)
    (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let ctx ← requireContext (baseConfig serverCert serverKey) "V6-shutdown-incomplete"
  try
    let conn1 ← acceptBounded server
    try
      let session1 ← requireSession ctx "V6-shutdown-incomplete pre-handshake"
      try
        requireNoOutput session1 "V6-shutdown-incomplete after Session.new"
        match ← Tls.Server.Session.handshake session1 with
        | .ok .wantInput => pure ()
        | .ok step => fail s!"V6-shutdown-incomplete: handshake returned {describeHandshakeStep step}"
        | .error error => fail s!"V6-shutdown-incomplete: handshake refused with {describeError error}"
        requireNoOutput session1 "V6-shutdown-incomplete after handshake wantInput"
        let outcome ← Tls.Server.Session.shutdown session1
        expectOutcome outcome .refused "V6-shutdown-incomplete pre-handshake"
        requireNoOutput session1 "V6-shutdown-incomplete after refused shutdown"
      finally
        Tls.Server.Session.free session1
    finally
      closeConn conn1
    let conn2 ← acceptBounded server
    try
      let session2 ← requireSession ctx "V6-shutdown-incomplete completed control"
      try
        requireCompleteHandshake session2 conn2 "V6-shutdown-incomplete completed control"
        let outcome ← Tls.Server.Session.shutdown session2
        expectOutcome outcome .queued "V6-shutdown-incomplete completed control"
        let _ ← drainCollect session2 conn2 64
        let (_, terminal) ← readUntilEnd session2 conn2 ByteArray.empty false 2048
        match terminal with
        | .eof => pure ()
        | .refused error => fail s!"V6-shutdown-incomplete control: read refused with {describeError error}"
        | .stuck reason => fail s!"V6-shutdown-incomplete control: {reason}"
        | .data _ => fail "V6-shutdown-incomplete control: read returned data after close"
      finally
        Tls.Server.Session.free session2
    finally
      closeConn conn2
  finally
    Tls.Server.Context.free ctx

private def caseV6WriteAfterPeerClose (options : Options)
    (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let ctx ← requireContext (baseConfig serverCert serverKey) "V6-write-after-peer-close"
  try
    let conn ← acceptBounded server
    try
      let session ← requireSession ctx "V6-write-after-peer-close"
      try
        requireCompleteHandshake session conn "V6-write-after-peer-close"
        let first ← readAttempt session conn 1024 false 1024
        match first with
        | .eof => pure ()
        | .data _ => fail "V6-write-after-peer-close: unexpected data before the peer close"
        | .refused error => fail s!"V6-write-after-peer-close: reading the peer close refused with {describeError error}"
        | .stuck reason => fail s!"V6-write-after-peer-close: {reason}"
        let payload := "late-write".toUTF8
        match ← Tls.Server.Session.write session payload 0 with
        | .error error => fail s!"V6-write-after-peer-close: write before local shutdown refused with {describeError error}"
        | .ok (.written count) =>
            check (count > 0) "V6-write-after-peer-close: write before local shutdown accepted no bytes"
        | .ok other => fail s!"V6-write-after-peer-close: write before local shutdown returned {describeWriteOutcome other}"
        let _ ← drainCollect session conn 64
        let outcome ← Tls.Server.Session.shutdown session
        expectOutcome outcome .queued "V6-write-after-peer-close"
        let _ ← drainCollect session conn 64
        match ← Tls.Server.Session.write session payload 0 with
        | .error .writeAfterShutdown => pure ()
        | .error error => fail s!"V6-write-after-peer-close: post-shutdown write refused with {describeError error}"
        | .ok other => fail s!"V6-write-after-peer-close: post-shutdown write returned {describeWriteOutcome other}"
      finally
        Tls.Server.Session.free session
    finally
      closeConn conn
  finally
    Tls.Server.Context.free ctx

/-! ## V7 — KeyUpdate -/

private def requireWantReadWithEmptyOutput (session : SSession) (conn : Conn) (what : String) : IO Unit := do
  let outcome ← Tls.Server.Session.read session 1024
  let output ← drainCollect session conn 64
  match outcome with
  | .ok .wantRead => pure ()
  | .ok (.data bytes) => fail s!"{what}: read returned {bytes.size} data bytes, expected wantRead"
  | .ok .eof => fail s!"{what}: read returned eof, expected wantRead"
  | .ok .wantWrite => fail s!"{what}: read returned wantWrite, expected wantRead"
  | .error error => fail s!"{what}: read refused with {describeError error}"
  unless output.isEmpty do
    fail s!"{what}: read queued {output.size} byte(s), expected no output"

private def requireReadDataWithOutput (session : SSession) (conn : Conn)
    (expected : ByteArray) (expectEmptyOutput : Bool) (what : String) : IO Unit := do
  let outcome ← Tls.Server.Session.read session 1024
  let output ← drainCollect session conn 64
  match outcome with
  | .ok (.data bytes) =>
      if !byteArrayEq bytes expected then
        fail s!"{what}: read returned {encodeHex bytes}, expected {encodeHex expected}"
      if expectEmptyOutput && !output.isEmpty then
        fail s!"{what}: read queued {output.size} byte(s), expected the answer to wait for the next write"
  | .ok other => fail s!"{what}: read returned {describeReadOutcome other}, expected data"
  | .error error => fail s!"{what}: read refused with {describeError error}, expected data"

private def feedKeyUpdateFlight (session : SSession) (conn : Conn) (expectedSize : Nat)
    (what : String) : IO Unit := do
  let bytes ← recvAtLeast conn expectedSize ByteArray.empty 1024
  match ← Tls.Server.Session.feed session bytes with
  | .error error => fail s!"{what}: feeding the KeyUpdate flight was refused with {describeError error}"
  | .ok _ => pure ()
  let _ ← drainCollect session conn 64

private def caseV7KeyUpdate (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let ctx ← requireContext (baseConfig serverCert serverKey) "V7-keyupdate"
  try
    -- (a) not-requested alone: read wants input, no output, channel still works.
    let conn1 ← acceptBounded server
    try
      let session1 ← requireSession ctx "V7-keyupdate not-requested alone"
      try
        requireCompleteHandshake session1 conn1 "V7-keyupdate not-requested alone"
        writeAllOrFail session1 conn1 "K".toUTF8 "V7-keyupdate not-requested alone trigger" false
        feedKeyUpdateFlight session1 conn1 27 "V7-keyupdate not-requested alone"
        expectNoFailure session1 "V7-keyupdate not-requested alone after KeyUpdate"
        requireWantReadWithEmptyOutput session1 conn1 "V7-keyupdate not-requested alone"
        expectNoFailure session1 "V7-keyupdate not-requested alone after read"
        writeAllOrFail session1 conn1 "probe".toUTF8 "V7-keyupdate not-requested alone" false
        let outcome ← Tls.Server.Session.shutdown session1
        expectOutcome outcome .queued "V7-keyupdate not-requested alone"
        let _ ← drainCollect session1 conn1 64
      finally
        Tls.Server.Session.free session1
    finally
      closeConn conn1
    -- (b) update-requested alone: handshake does not consume it, read wants input, the
    --     answer is queued with the next write and not on read.
    let conn2 ← acceptBounded server
    try
      let session2 ← requireSession ctx "V7-keyupdate requested alone"
      try
        requireCompleteHandshake session2 conn2 "V7-keyupdate requested alone"
        writeAllOrFail session2 conn2 "K".toUTF8 "V7-keyupdate requested alone trigger" false
        feedKeyUpdateFlight session2 conn2 27 "V7-keyupdate requested alone"
        expectNoFailure session2 "V7-keyupdate requested alone after KeyUpdate"
        match ← Tls.Server.Session.handshake session2 with
        | .ok .complete => pure ()
        | .ok step => fail s!"V7-keyupdate requested alone: handshake after completion returned {describeHandshakeStep step}"
        | .error error => fail s!"V7-keyupdate requested alone: handshake after completion refused with {describeError error}"
        let postHandshake ← drainCollect session2 conn2 64
        check postHandshake.isEmpty "V7-keyupdate requested alone: handshake after completion queued output"
        requireWantReadWithEmptyOutput session2 conn2 "V7-keyupdate requested alone"
        let outcome1 ← Tls.Server.Session.write session2 "a".toUTF8 0
        let output1 ← drainCollect session2 conn2 64
        match outcome1 with
        | .ok (.written count) => check (count == 1) s!"V7-keyupdate requested alone: first write accepted {count.toNat} byte(s)"
        | .ok other => fail s!"V7-keyupdate requested alone: first write returned {describeWriteOutcome other}"
        | .error error => fail s!"V7-keyupdate requested alone: first write refused with {describeError error}"
        let outcome2 ← Tls.Server.Session.write session2 "b".toUTF8 0
        let output2 ← drainCollect session2 conn2 64
        match outcome2 with
        | .ok (.written count) => check (count == 1) s!"V7-keyupdate requested alone: second write accepted {count.toNat} byte(s)"
        | .ok other => fail s!"V7-keyupdate requested alone: second write returned {describeWriteOutcome other}"
        | .error error => fail s!"V7-keyupdate requested alone: second write refused with {describeError error}"
        check (output1.size >= output2.size + 20)
          s!"V7-keyupdate requested alone: the next write queued {output1.size} bytes and the following {output2.size}, so no KeyUpdate answer was piggybacked"
        let shutdownOut ← Tls.Server.Session.shutdown session2
        expectOutcome shutdownOut .queued "V7-keyupdate requested alone"
        let _ ← drainCollect session2 conn2 64
      finally
        Tls.Server.Session.free session2
    finally
      closeConn conn2
    -- (c) update-requested with application data in the same flight.
    let conn3 ← acceptBounded server
    try
      let session3 ← requireSession ctx "V7-keyupdate requested with data"
      try
        requireCompleteHandshake session3 conn3 "V7-keyupdate requested with data"
        writeAllOrFail session3 conn3 "K".toUTF8 "V7-keyupdate requested with data trigger" false
        let payload := "payload".toUTF8
        feedKeyUpdateFlight session3 conn3 (27 + (22 + payload.size)) "V7-keyupdate requested with data"
        expectNoFailure session3 "V7-keyupdate requested with data after feed"
        requireReadDataWithOutput session3 conn3 payload true "V7-keyupdate requested with data"
        expectNoFailure session3 "V7-keyupdate requested with data after read"
        writeAllOrFail session3 conn3 "ack".toUTF8 "V7-keyupdate requested with data ack" false
        let outcome ← Tls.Server.Session.shutdown session3
        expectOutcome outcome .queued "V7-keyupdate requested with data"
        let _ ← drainCollect session3 conn3 64
      finally
        Tls.Server.Session.free session3
    finally
      closeConn conn3
    -- (d) not-requested with application data in the same flight; handshake does not consume it.
    let conn4 ← acceptBounded server
    try
      let session4 ← requireSession ctx "V7-keyupdate not-requested with data"
      try
        requireCompleteHandshake session4 conn4 "V7-keyupdate not-requested with data"
        writeAllOrFail session4 conn4 "K".toUTF8 "V7-keyupdate not-requested with data trigger" false
        let payload := "data".toUTF8
        feedKeyUpdateFlight session4 conn4 (27 + (22 + payload.size)) "V7-keyupdate not-requested with data"
        expectNoFailure session4 "V7-keyupdate not-requested with data after feed"
        match ← Tls.Server.Session.handshake session4 with
        | .ok .complete => pure ()
        | .ok step => fail s!"V7-keyupdate not-requested with data: handshake after completion returned {describeHandshakeStep step}"
        | .error error => fail s!"V7-keyupdate not-requested with data: handshake after completion refused with {describeError error}"
        let postHandshake ← drainCollect session4 conn4 64
        check postHandshake.isEmpty "V7-keyupdate not-requested with data: handshake after completion queued output"
        requireReadDataWithOutput session4 conn4 payload true "V7-keyupdate not-requested with data"
        expectNoFailure session4 "V7-keyupdate not-requested with data after read"
        writeAllOrFail session4 conn4 "ack".toUTF8 "V7-keyupdate not-requested with data ack" false
        let outcome ← Tls.Server.Session.shutdown session4
        expectOutcome outcome .queued "V7-keyupdate not-requested with data"
        let _ ← drainCollect session4 conn4 64
      finally
        Tls.Server.Session.free session4
    finally
      closeConn conn4
    -- (e) update-requested alone followed by shutdown: only close_notify is queued.
    let conn5 ← acceptBounded server
    try
      let session5 ← requireSession ctx "V7-keyupdate shutdown"
      try
        requireCompleteHandshake session5 conn5 "V7-keyupdate shutdown"
        writeAllOrFail session5 conn5 "K".toUTF8 "V7-keyupdate shutdown trigger" false
        feedKeyUpdateFlight session5 conn5 27 "V7-keyupdate shutdown"
        expectNoFailure session5 "V7-keyupdate shutdown after KeyUpdate"
        requireWantReadWithEmptyOutput session5 conn5 "V7-keyupdate shutdown"
        let outcome ← Tls.Server.Session.shutdown session5
        expectOutcome outcome .queued "V7-keyupdate shutdown"
        let closeOutput ← drainCollect session5 conn5 64
        check (closeOutput.size == 24)
          s!"V7-keyupdate shutdown: shutdown queued {closeOutput.size} byte(s), expected only the 24-byte close_notify"
      finally
        Tls.Server.Session.free session5
    finally
      closeConn conn5
  finally
    Tls.Server.Context.free ctx

/-! ## V8 — tickets, resumption, and renegotiation suppression -/

private def v8Session (server : Std.Async.TCP.Socket.Server) (ctx : SContext)
    (what : String) : IO Unit := do
  let conn ← acceptBounded server
  try
    let session ← requireSession ctx what
    try
      requireCompleteHandshake session conn what
      requireAlpn session "h2" what
      requireNoOutput session s!"{what} after completion"
      match ← Tls.Server.Session.handshake session with
      | .ok .complete => pure ()
      | .ok step => fail s!"{what}: handshake after completion returned {describeHandshakeStep step}"
      | .error error => fail s!"{what}: handshake after completion refused with {describeError error}"
      let secondOutput ← drainCollect session conn 64
      check secondOutput.isEmpty s!"{what}: a second handshake call queued {secondOutput.size} byte(s)"
      requireAlpn session "h2" s!"{what} after the renegotiation attempt"
      requireNoOutput session s!"{what} after the renegotiation attempt"
      let outcome ← Tls.Server.Session.shutdown session
      expectOutcome outcome .queued what
      let _ ← drainCollect session conn 64
      let (_, terminal) ← readUntilEnd session conn ByteArray.empty false 2048
      match terminal with
      | .eof => pure ()
      | .refused error => fail s!"{what}: close read refused with {describeError error}"
      | .stuck reason => fail s!"{what}: {reason}"
      | .data _ => fail s!"{what}: read returned data after close_notify"
    finally
      Tls.Server.Session.free session
  finally
    closeConn conn

private def caseV8Tickets (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let ctx ← requireContext (baseConfig serverCert serverKey) "V8-tickets"
  try
    v8Session server ctx "V8-tickets first connection"
    v8Session server ctx "V8-tickets second connection"
  finally
    Tls.Server.Context.free ctx

/-! ## V9 — TLS 1.3 only and malformed ClientHello rows -/

private def caseV9Tls12 (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let base := baseConfig serverCert serverKey
  let _ ← runRefusalHandshake server base (.refused .protocolVersion (some 70)) "V9-tls12 refusal"
  runAlpnHandshakeControl server base (some "h2") "V9-tls12 TLS 1.3 control"

private def caseV9MalformedHello (options : Options)
    (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let shortAlert ← requireAlertExpectation options 0
  let emptyAlert ← requireAlertExpectation options 1
  let sigalgsAlert ← requireAlertExpectation options 2
  let base := baseConfig serverCert serverKey
  let allowed : List Tls.Error := [.handshake, .record]
  let checkRawRefusal (alert : UInt8) (what : String) : IO Unit := do
    let ctx ← requireContext base what
    try
      let conn ← acceptBounded server
      try
        let session ← requireSession ctx what
        try
          let result ← pumpHandshake session conn false 65536
          let _ ← expectHandshakeRefusedCauseAlert result allowed alert what
          requireNoAlpn session s!"{what} after refusal"
          requireNoSubject session s!"{what} after refusal"
        finally
          Tls.Server.Session.free session
      finally
        closeConn conn
    finally
      Tls.Server.Context.free ctx
  checkRawRefusal shortAlert "V9-malformed-hello short ClientHello"
  checkRawRefusal emptyAlert "V9-malformed-hello empty ClientHello"
  checkRawRefusal sigalgsAlert "V9-malformed-hello missing signature algorithms"
  runAlpnHandshakeControl server base (some "h2") "V9-malformed-hello valid control"

/-! ## V10 — accessors and the failure peek -/

private def caseV10Accessors (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let ctx ← requireContext (baseConfig serverCert serverKey) "V10-accessors"
  try
    -- (A) allowed completion, idle and buffered plaintext, orderly close.
    let connA ← acceptBounded server
    try
      let sessionA ← requireSession ctx "V10-accessors allowed session"
      try
        requireNoAlpn sessionA "V10-accessors before completion"
        requireNoSubject sessionA "V10-accessors before completion"
        requireCompleteHandshake sessionA connA "V10-accessors allowed handshake"
        requireAlpn sessionA "h2" "V10-accessors after completion"
        requireNoSubject sessionA "V10-accessors without mTLS"
        expectNoFailure sessionA "V10-accessors idle"
        writeAllOrFail sessionA connA "K".toUTF8 "V10-accessors allowed trigger" false
        let bufferedRecord ← recvAtLeast connA 30 ByteArray.empty 1024
        match ← Tls.Server.Session.feed sessionA bufferedRecord with
        | .error error => fail s!"V10-accessors: feeding buffered plaintext was refused with {describeError error}"
        | .ok _ => pure ()
        let _ ← drainCollect sessionA connA 64
        expectNoFailure sessionA "V10-accessors buffered plaintext"
        let first ← readAttempt sessionA connA 1024 false 1024
        match first with
        | .data bytes =>
            if !byteArrayEq bytes "buffered".toUTF8 then
              fail s!"V10-accessors: buffered read returned {encodeHex bytes}, expected buffered"
        | .eof => fail "V10-accessors: the buffered read reached eof before the data"
        | .refused error => fail s!"V10-accessors: the buffered read refused with {describeError error}"
        | .stuck reason => fail s!"V10-accessors: {reason}"
        let (_, terminal) ← readUntilEnd sessionA connA ByteArray.empty false 2048
        match terminal with
        | .eof => pure ()
        | .refused error => fail s!"V10-accessors: orderly close read refused with {describeError error}"
        | .stuck reason => fail s!"V10-accessors: {reason}"
        | .data _ => fail "V10-accessors: read returned data after the peer close_notify"
        expectNoFailure sessionA "V10-accessors orderly close"
        let outcome ← Tls.Server.Session.shutdown sessionA
        expectOutcome outcome .queued "V10-accessors"
        let _ ← drainCollect sessionA connA 64
      finally
        Tls.Server.Session.free sessionA
    finally
      closeConn connA
    -- (B) abrupt transport end: failure? none, read refuses truncated.
    let connB ← acceptBounded server
    try
      let sessionB ← requireSession ctx "V10-accessors abrupt session"
      try
        requireCompleteHandshake sessionB connB "V10-accessors abrupt handshake"
        feedUntilEof sessionB connB 2048
        expectNoFailure sessionB "V10-accessors abrupt end"
        let (received, terminal) ← readUntilEnd sessionB connB ByteArray.empty true 2048
        if !byteArrayEq received "abrupt".toUTF8 then
          fail s!"V10-accessors: abrupt read returned {encodeHex received}, expected abrupt"
        match terminal with
        | .refused (.refused .truncated _) => pure ()
        | .eof => fail "V10-accessors: abrupt end reported a clean eof"
        | other => fail s!"V10-accessors: abrupt end terminal was {describeReadAttempt other}"
        expectNoFailure sessionB "V10-accessors after abrupt read"
      finally
        Tls.Server.Session.free sessionB
    finally
      closeConn connB
    -- (C) malformed record fed without a peer: failure? none, read refuses record.
    let connC ← acceptBounded server
    try
      let sessionC ← requireSession ctx "V10-accessors malformed record session"
      try
        match ← Tls.Server.Session.handshake sessionC with
        | .ok .wantInput => pure ()
        | .ok step => fail s!"V10-accessors: fresh handshake returned {describeHandshakeStep step}"
        | .error error => fail s!"V10-accessors: fresh handshake refused with {describeError error}"
        requireNoOutput sessionC "V10-accessors malformed record fresh session"
        match ← Tls.Server.Session.feed sessionC malformedRecord with
        | .error error => fail s!"V10-accessors: feeding the malformed record was refused with {describeError error}"
        | .ok _ => pure ()
        expectNoFailure sessionC "V10-accessors malformed record"
        match ← Tls.Server.Session.read sessionC 1024 with
        | .error error =>
            match error with
            | .refused .record _ => pure ()
            | other => fail s!"V10-accessors: malformed record read refused with {describeError other}, expected record"
        | .ok outcome => fail s!"V10-accessors: malformed record read returned {describeReadOutcome outcome}"
        let _ ← drainCollect sessionC connC 64
        requireNoAlpn sessionC "V10-accessors malformed record"
        requireNoSubject sessionC "V10-accessors malformed record"
      finally
        Tls.Server.Session.free sessionC
    finally
      closeConn connC
    -- (D) KeyUpdate: failure? none and the read stays transparent.
    let connD ← acceptBounded server
    try
      let sessionD ← requireSession ctx "V10-accessors KeyUpdate session"
      try
        requireCompleteHandshake sessionD connD "V10-accessors KeyUpdate handshake"
        writeAllOrFail sessionD connD "K".toUTF8 "V10-accessors KeyUpdate trigger" false
        feedKeyUpdateFlight sessionD connD 27 "V10-accessors KeyUpdate"
        expectNoFailure sessionD "V10-accessors KeyUpdate"
        requireWantReadWithEmptyOutput sessionD connD "V10-accessors KeyUpdate"
        expectNoFailure sessionD "V10-accessors KeyUpdate after read"
        let outcome ← Tls.Server.Session.shutdown sessionD
        expectOutcome outcome .queued "V10-accessors KeyUpdate"
        let _ ← drainCollect sessionD connD 64
      finally
        Tls.Server.Session.free sessionD
    finally
      closeConn connD
    -- (E) peer-stated fatal alert after completion: failure? returns the typed refusal and the
    --     following read replays it.
    let connE ← acceptBounded server
    try
      let sessionE ← requireSession ctx "V10-accessors fatal-alert session"
      try
        requireCompleteHandshake sessionE connE "V10-accessors fatal-alert handshake"
        writeAllOrFail sessionE connE "K".toUTF8 "V10-accessors fatal-alert trigger" false
        let alertRecord ← recvAtLeast connE 24 ByteArray.empty 1024
        match ← Tls.Server.Session.feed sessionE alertRecord with
        | .error error => fail s!"V10-accessors: feeding the peer alert was refused with {describeError error}"
        | .ok _ => pure ()
        let _ ← drainCollect sessionE connE 64
        let expected : SError := .refused .record (some 80)
        expectFailure sessionE expected "V10-accessors fatal alert"
        expectFailure sessionE expected "V10-accessors fatal alert repeated"
        match ← Tls.Server.Session.read sessionE 1024 with
        | .error error =>
            if error == expected then
              pure ()
            else
              fail s!"V10-accessors: the read after the peer alert refused with {describeError error}, expected {describeError expected}"
        | .ok outcome => fail s!"V10-accessors: the read after the peer alert returned {describeReadOutcome outcome}"
        let _ ← drainCollect sessionE connE 64
      finally
        Tls.Server.Session.free sessionE
    finally
      closeConn connE
    -- (F) any refusal leaves both accessors none.
    let connF ← acceptBounded server
    try
      let sessionF ← requireSession ctx "V10-accessors refusal session"
      try
        let result ← pumpHandshake sessionF connF false 65536
        let _ ← expectHandshakeError result (.noCommonAlpn (some 120)) "V10-accessors refusal"
        requireNoAlpn sessionF "V10-accessors after refusal"
        requireNoSubject sessionF "V10-accessors after refusal"
      finally
        Tls.Server.Session.free sessionF
    finally
      closeConn connF
  finally
    Tls.Server.Context.free ctx

/-! ## V11 — post-release errors and idempotent release -/

private def caseV11Released (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let ctx ← requireContext (baseConfig serverCert serverKey) "V11-released"
  try
    -- Completed and cleanly closed session, then every post-free operation.
    let conn1 ← acceptBounded server
    let session1 ← requireSession ctx "V11-released completed session"
    requireCompleteHandshake session1 conn1 "V11-released completed session"
    let outcome ← Tls.Server.Session.shutdown session1
    expectOutcome outcome .queued "V11-released completed session"
    let _ ← drainCollect session1 conn1 64
    let (_, terminal) ← readUntilEnd session1 conn1 ByteArray.empty false 2048
    match terminal with
    | .eof => pure ()
    | other => fail s!"V11-released: clean close terminal was {describeReadAttempt other}"
    Tls.Server.Session.free session1
    closeConn conn1
    -- Second free is a no-op.
    Tls.Server.Session.free session1
    expectIOErrorNaming "handshake after free" "Tls.Server.handshake"
      (do let _ ← Tls.Server.Session.handshake session1; pure ())
    expectIOErrorNaming "feed after free" "Tls.Server.feed"
      (do let _ ← Tls.Server.Session.feed session1 ByteArray.empty; pure ())
    expectIOErrorNaming "inputEof after free" "Tls.Server.inputEof"
      (Tls.Server.Session.inputEof session1)
    expectIOErrorNaming "read after free" "Tls.Server.read"
      (do let _ ← Tls.Server.Session.read session1 16; pure ())
    expectIOErrorNaming "write after free" "Tls.Server.write"
      (do let _ ← Tls.Server.Session.write session1 ByteArray.empty 0; pure ())
    expectIOErrorNaming "takeOutput after free" "Tls.Server.takeOutput"
      (do let _ ← Tls.Server.Session.takeOutput session1; pure ())
    expectIOErrorNaming "shutdown after free" "Tls.Server.shutdown"
      (do let _ ← Tls.Server.Session.shutdown session1; pure ())
    expectIOErrorNaming "selectedAlpn after free" "Tls.Server.selectedAlpn"
      (do let _ ← Tls.Server.Session.selectedAlpn session1; pure ())
    expectIOErrorNaming "failure? after free" "Tls.Server.failure?"
      (do let _ ← Tls.Server.Session.failure? session1; pure ())
    expectIOErrorNaming "peerSubject? after free" "Tls.Server.peerSubject?"
      (do let _ ← Tls.Server.Session.peerSubject? session1; pure ())
    -- A refused handshake is a safe free path.
    let conn2 ← acceptBounded server
    try
      let session2 ← requireSession ctx "V11-released refused session"
      try
        let result ← pumpHandshake session2 conn2 false 65536
        let _ ← expectHandshakeError result (.noCommonAlpn (some 120)) "V11-released refused session"
      finally
        Tls.Server.Session.free session2
      Tls.Server.Session.free session2
    finally
      closeConn conn2
    -- An abrupt close is a safe free path.
    let conn3 ← acceptBounded server
    try
      let session3 ← requireSession ctx "V11-released abrupt session"
      try
        requireCompleteHandshake session3 conn3 "V11-released abrupt session"
        feedUntilEof session3 conn3 2048
        let (_, terminal) ← readUntilEnd session3 conn3 ByteArray.empty true 2048
        match terminal with
        | .refused (.refused .truncated _) => pure ()
        | other => fail s!"V11-released: abrupt terminal was {describeReadAttempt other}"
      finally
        Tls.Server.Session.free session3
      Tls.Server.Session.free session3
    finally
      closeConn conn3
    Tls.Server.Context.free ctx
    Tls.Server.Context.free ctx
    expectIOErrorNaming "Session.new on a freed context" "Tls.Server.Session.new"
      (do let _ ← Tls.Server.Session.new ctx; pure ())
  finally
    Tls.Server.Context.free ctx

/-! ## V12 — context reuse and lifetime -/

private inductive OneStep where
  | done
  | running (inputEnded : Bool)

private def handshakeOneStep (session : SSession) (conn : Conn)
    (inputEnded : Bool) : IO OneStep := do
  match ← Tls.Server.Session.handshake session with
  | .error error => do
      let _ ← drainCollect session conn 64
      fail s!"interleaved handshake refused with {describeError error}"
  | .ok .complete => do
      let _ ← drainCollect session conn 64
      pure .done
  | .ok .wantOutput => do
      let _ ← drainCollect session conn 64
      pure (.running inputEnded)
  | .ok .wantInput => do
      let _ ← drainCollect session conn 64
      if inputEnded then
        fail "an interleaved handshake wanted input after the transport ended"
      else
        match ← recvBounded conn 65536 with
        | some bytes =>
            match ← Tls.Server.Session.feed session bytes with
            | .error error => fail s!"interleaved feed refused with {describeError error}"
            | .ok _ => do
                let _ ← drainCollect session conn 64
                pure (.running false)
        | none => do
            Tls.Server.Session.inputEof session
            pure (.running true)

private partial def interleaveHandshakes (sessionA : SSession) (connA : Conn)
    (sessionB : SSession) (connB : Conn) (doneA doneB : Bool)
    (endedA endedB : Bool) (fuel : Nat) : IO Unit := do
  if fuel = 0 then
    fail "the interleaved handshake did not complete"
  else
    let (doneA, endedA) ←
      if doneA then pure (true, endedA)
      else
        match ← handshakeOneStep sessionA connA endedA with
        | .done => pure (true, endedA)
        | .running ended => pure (false, ended)
    let (doneB, endedB) ←
      if doneB then pure (true, endedB)
      else
        match ← handshakeOneStep sessionB connB endedB with
        | .done => pure (true, endedB)
        | .running ended => pure (false, ended)
    if doneA && doneB then
      pure ()
    else
      interleaveHandshakes sessionA connA sessionB connB doneA doneB endedA endedB (fuel - 1)

private def caseV12Reuse (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let badCert ← requireStringIO options.badServerCert "--bad-server-cert"
  let base := baseConfig serverCert serverKey
  -- Create/refuse/free paths: a shape refusal and a certificate load refusal allocate no context.
  expectContextRefusal { base with serverCertFile := badCert } .serverCertificate
    "V12-reuse certificate refusal path"
  expectContextRefusal { base with alpn := #[] } (.refused .setup none)
    "V12-reuse ALPN refusal path"
  let ctx ← requireContext base "V12-reuse"
  try
    -- A session created and released without a handshake covers the create/free path.
    let idleSession ← requireSession ctx "V12-reuse idle session"
    Tls.Server.Session.free idleSession
    runHandshakeControl server ctx (some "h2") "V12-reuse first sequential session"
    runHandshakeControl server ctx (some "h2") "V12-reuse second sequential session"
    -- Two interleaved sessions over the same context.
    let connA ← acceptBounded server
    let sessionA ← requireSession ctx "V12-reuse interleaved session A"
    let connB ← acceptBounded server
    let sessionB ← requireSession ctx "V12-reuse interleaved session B"
    try
      try
        interleaveHandshakes sessionA connA sessionB connB false false false false 65536
        requireAlpn sessionA "h2" "V12-reuse interleaved session A"
        requireAlpn sessionB "h2" "V12-reuse interleaved session B"
        requireNoOutput sessionA "V12-reuse interleaved session A after completion"
        requireNoOutput sessionB "V12-reuse interleaved session B after completion"
        -- Freeing one session leaves the other live.
        Tls.Server.Session.free sessionA
        closeConn connA
        -- Freeing the context leaves the live session usable through its own reference.
        Tls.Server.Context.free ctx
        let payload := "live".toUTF8
        let first ← readAttempt sessionB connB 1024 false 1024
        match first with
        | .data bytes =>
            if !byteArrayEq bytes payload then
              fail s!"V12-reuse: live session read {encodeHex bytes}, expected live"
        | other => fail s!"V12-reuse: live session read returned {describeReadAttempt other}"
        writeAllOrFail sessionB connB payload "V12-reuse live session echo" false
        let outcome ← Tls.Server.Session.shutdown sessionB
        expectOutcome outcome .queued "V12-reuse live session"
        let _ ← drainCollect sessionB connB 64
        let (_, terminal) ← readUntilEnd sessionB connB ByteArray.empty false 2048
        match terminal with
        | .eof => pure ()
        | other => fail s!"V12-reuse: live session close terminal was {describeReadAttempt other}"
      finally
        Tls.Server.Session.free sessionA
        Tls.Server.Session.free sessionB
    finally
      closeConn connA
      closeConn connB
    Tls.Server.Session.free sessionB
    Tls.Server.Context.free ctx
    Tls.Server.Context.free ctx
    expectIOErrorNaming "Session.new on a freed context" "Tls.Server.Session.new"
      (do let _ ← Tls.Server.Session.new ctx; pure ())
  finally
    Tls.Server.Context.free ctx

/-! ## V14 — concurrent context sharing -/

private def concurrentWorkerCount : Nat := 4
private def concurrentPayloadSize : Nat := 4096
private def concurrentBarrierParticipants : Nat := 5
private def concurrentWorkerSeeds : Array Nat := #[1, 2, 3, 4]

private partial def readExactLoop (session : SSession) (conn : Conn) (needed : Nat)
    (acc : ByteArray) (fuel : Nat) (what : String) : IO ByteArray := do
  if acc.size == needed then
    pure acc
  else if acc.size > needed then
    fail s!"{what}: the read collected {acc.size} byte(s), more than the {needed}-byte payload"
  else if fuel = 0 then
    fail s!"{what}: the read stopped after {acc.size} of {needed} bytes"
  else
    let remaining := needed - acc.size
    match ← readAttempt session conn remaining false 65536 with
    | .data bytes =>
        if bytes.isEmpty then
          fail s!"{what}: a read returned an empty plaintext chunk"
        else if bytes.size > remaining then
          fail s!"{what}: a read returned {bytes.size} byte(s), beyond the {remaining} remaining"
        else
          readExactLoop session conn needed (ByteArray.append acc bytes) (fuel - 1) what
    | .eof => fail s!"{what}: the read reached eof after {acc.size} of {needed} bytes"
    | .refused error => fail s!"{what}: the read was refused with {describeError error}"
    | .stuck reason => fail s!"{what}: {reason}"

private def readExact (session : SSession) (conn : Conn) (needed : Nat)
    (what : String) : IO ByteArray :=
  readExactLoop session conn needed ByteArray.empty 65536 what

private def echoFlow (session : SSession) (conn : Conn) (what : String) : IO ByteArray := do
  requireCompleteHandshake session conn what
  requireAlpn session "h2" what
  expectNoFailure session what
  let payload ← readExact session conn concurrentPayloadSize what
  writeAllOrFail session conn payload s!"{what} echo" false
  let outcome ← Tls.Server.Session.shutdown session
  expectOutcome outcome .queued s!"{what} shutdown"
  let _ ← drainCollect session conn 64
  let (extra, terminal) ← readUntilEnd session conn ByteArray.empty false 2048
  if !extra.isEmpty then
    fail s!"{what}: the read returned {extra.size} unexpected byte(s) after the echo"
  match terminal with
  | .eof => pure ()
  | .data _ => fail s!"{what}: the read returned data after the peer close_notify"
  | .refused error => fail s!"{what}: the close read was refused with {describeError error}"
  | .stuck reason => fail s!"{what}: {reason}"
  expectNoFailure session s!"{what} after the close"
  pure payload

private structure WorkerOutcome where
  index : Nat
  ok : Bool
  reason : String
  tid0 : UInt64
  tid1 : UInt64
  tid2 : UInt64
  seed : Nat
  payloadLen : Nat
  sessionNewStartNs : Nat
  sessionNewEndNs : Nat
  flowStartNs : Nat
  flowEndNs : Nat

private def runConcurrentWorker (index : Nat) (ctx : SContext) (barrier : Std.Barrier)
    (conn : Conn) : IO WorkerOutcome := do
  let tid0 ← IO.getTID
  let flowStartNs ← IO.monoNanosNow
  let _ ← barrier.wait
  let sessionNewStartNs ← IO.monoNanosNow
  let result ← Tls.Server.Session.new ctx
  let sessionNewEndNs ← IO.monoNanosNow
  let tid1 ← IO.getTID
  let base : WorkerOutcome :=
    { index := index, ok := false, reason := "", tid0 := tid0, tid1 := tid1, tid2 := 0, seed := 0,
      payloadLen := 0, sessionNewStartNs := sessionNewStartNs,
      sessionNewEndNs := sessionNewEndNs, flowStartNs := flowStartNs, flowEndNs := flowStartNs }
  match result with
  | .error error =>
      closeConn conn
      pure { base with reason := s!"worker {index}: Session.new refused with {describeError error}" }
  | .ok session =>
      try
        try
          let outcome ← try
              let payload ← echoFlow session conn s!"worker {index}"
              let tid2 ← IO.getTID
              let flowEndNs ← IO.monoNanosNow
              if payload.size != concurrentPayloadSize then
                pure { base with
                  tid2 := tid2
                  flowEndNs := flowEndNs
                  payloadLen := payload.size
                  reason := s!"worker {index}: the echoed payload was {payload.size} byte(s), expected {concurrentPayloadSize}" }
              else do
                let mut matchedSeeds : Array Nat := #[]
                for seed in concurrentWorkerSeeds do
                  if byteArrayEq payload (seededPatternPayload concurrentPayloadSize seed) then
                    matchedSeeds := matchedSeeds.push seed
                if matchedSeeds.size != 1 then
                  pure { base with
                    tid2 := tid2
                    flowEndNs := flowEndNs
                    payloadLen := payload.size
                    reason := s!"worker {index}: the echoed payload matched {matchedSeeds.size} candidate seed(s), expected exactly one" }
                else
                  pure { base with
                    ok := true
                    tid2 := tid2
                    flowEndNs := flowEndNs
                    seed := matchedSeeds.getD 0 0
                    payloadLen := payload.size }
            catch error =>
              let tid2 ← IO.getTID
              let flowEndNs ← IO.monoNanosNow
              pure { base with
                tid2 := tid2
                flowEndNs := flowEndNs
                reason := s!"worker {index}: {error}" }
          pure outcome
        finally
          Tls.Server.Session.free session
      finally
        closeConn conn

private def writeThreadEvidence (path : String) (mainTid : UInt64)
    (workers : Array WorkerOutcome) : IO Unit := do
  let mut lines : Array String := #[
    "worker_count=4",
    "payload_size=4096",
    "barrier_participants=5",
    s!"main_thread={mainTid}"
  ]
  for worker in workers do
    let i := worker.index
    lines := lines.push s!"worker_{i}_thread={worker.tid0}"
    lines := lines.push s!"worker_{i}_session_new_thread={worker.tid1}"
    lines := lines.push s!"worker_{i}_handshake_thread={worker.tid2}"
    lines := lines.push s!"worker_{i}_payload_seed={worker.seed}"
    lines := lines.push s!"worker_{i}_session_new_start_ns={worker.sessionNewStartNs}"
    lines := lines.push s!"worker_{i}_session_new_end_ns={worker.sessionNewEndNs}"
    lines := lines.push s!"worker_{i}_flow_start_ns={worker.flowStartNs}"
    lines := lines.push s!"worker_{i}_flow_end_ns={worker.flowEndNs}"
  IO.FS.writeFile path (String.intercalate "\n" lines.toList ++ "\n")

private def requireDistinctWorkerThreads (mainTid : UInt64)
    (workers : Array WorkerOutcome) : IO Unit := do
  let mut ids : Array UInt64 := #[mainTid]
  for worker in workers do
    check (worker.tid0 == worker.tid1)
      s!"worker {worker.index}: Session.new ran on thread {worker.tid1}, not the worker thread {worker.tid0}"
    check (worker.tid1 == worker.tid2)
      s!"worker {worker.index}: the handshake ran on thread {worker.tid2}, not the Session.new thread {worker.tid1}"
    ids := ids.push worker.tid0
  for i in List.range ids.size do
    for j in List.range ids.size do
      if i < j then
        let left := ids.getD i 0
        let right := ids.getD j 0
        check (left != right)
          s!"V14-concurrent: thread id {left} was observed on more than one of the main thread and four worker threads"

private def requireDistinctWorkerSeeds (workers : Array WorkerOutcome) : IO Unit := do
  let mut seeds : Array Nat := #[]
  for worker in workers do
    check (worker.payloadLen == concurrentPayloadSize)
      s!"worker {worker.index}: the echoed payload was {worker.payloadLen} byte(s), expected {concurrentPayloadSize}"
    check (worker.seed >= 1 && worker.seed <= 4)
      s!"worker {worker.index}: the payload seed {worker.seed} is outside 1..4"
    seeds := seeds.push worker.seed
  for i in List.range seeds.size do
    for j in List.range seeds.size do
      if i < j then
        let left := seeds.getD i 0
        let right := seeds.getD j 0
        check (left != right)
          s!"V14-concurrent: workers {i + 1} and {j + 1} exchanged the same payload seed {left}"
        check (!byteArrayEq (seededPatternPayload concurrentPayloadSize left)
                              (seededPatternPayload concurrentPayloadSize right))
          s!"V14-concurrent: payload seeds {left} and {right} did not produce distinct payloads"

private def caseV14Concurrent (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  let serverCert ← requireStringIO options.serverCert "--server-cert"
  let serverKey ← requireStringIO options.serverKey "--server-key"
  let evidencePath ← requireStringIO options.evidenceFile "--evidence-file"
  let ctx ← requireContext (baseConfig serverCert serverKey) "V14-concurrent"
  let ctx ← Runtime.markMultiThreaded ctx
  let barrier ← Std.Barrier.new concurrentBarrierParticipants
  let barrier ← Runtime.markMultiThreaded barrier
  try
    let mainTid ← IO.getTID
    -- A sequential control session on the main thread over the shared context before any worker starts.
    let controlConn ← acceptBounded server
    let controlPayload ← try
        let controlSession ← requireSession ctx "V14-concurrent control"
        try
          echoFlow controlSession controlConn "V14-concurrent control"
        finally
          Tls.Server.Session.free controlSession
      finally
        closeConn controlConn
    check (byteArrayEq controlPayload (seededPatternPayload concurrentPayloadSize 0))
      "V14-concurrent control: the echoed payload did not match the seed-0 4096-byte pattern"
    -- Four worker connections, each handed exclusively to one dedicated-thread worker.
    let mut workerConns : Array Conn := #[]
    for _ in List.range concurrentWorkerCount do
      workerConns := workerConns.push (← acceptBounded server)
    let mut tasks : Array (Task (Except IO.Error WorkerOutcome)) := #[]
    for i in List.range concurrentWorkerCount do
      let some conn := workerConns[i]?
        | fail "V14-concurrent: a worker connection was missing"
      let task ← IO.asTask (runConcurrentWorker (i + 1) ctx barrier conn)
        (prio := Task.Priority.dedicated)
      tasks := tasks.push task
    let _ ← barrier.wait
    let mut workers : Array WorkerOutcome := #[]
    let mut failures : Array String := #[]
    for task in tasks do
      match ← IO.wait task with
      | .ok outcome =>
          workers := workers.push outcome
          unless outcome.ok do
            failures := failures.push outcome.reason
      | .error error =>
          failures := failures.push s!"a worker task failed: {error}"
    unless failures.isEmpty do
      fail s!"V14-concurrent: {String.intercalate "; " failures.toList}"
    check (workers.size == concurrentWorkerCount)
      s!"V14-concurrent: observed {workers.size} worker outcome(s), expected {concurrentWorkerCount}"
    requireDistinctWorkerThreads mainTid workers
    requireDistinctWorkerSeeds workers
    for worker in workers do
      check (worker.sessionNewEndNs >= worker.sessionNewStartNs)
        s!"worker {worker.index}: the Session.new timestamps went backwards"
      check (worker.flowEndNs >= worker.flowStartNs)
        s!"worker {worker.index}: the flow timestamps went backwards"
    writeThreadEvidence evidencePath mainTid workers
  finally
    Tls.Server.Context.free ctx

/-! ## V13 — library import boundary -/

private def caseV13Import (options : Options) : IO Unit := do
  let root ← requireStringIO options.repoRoot "--repo-root"
  let libraryFiles := #[
    "Tls.lean",
    "Tls/Config.lean",
    "Tls/Session.lean",
    "Tls/Handshake.lean",
    "Tls/Server.lean",
    "Tls/Policy.lean"
  ]
  let mut inspected := 0
  for relative in libraryFiles do
    let content ← IO.FS.readFile (root ++ "/" ++ relative)
    check (!content.contains "Std.Async") s!"{relative} imports or names Std.Async"
    check (!content.contains "LeanIn") s!"{relative} imports or names LeanIn"
    inspected := inspected + 1
  check (inspected == libraryFiles.size) "the library import search did not inspect every module"
  let control ← IO.FS.readFile (root ++ "/Tls/Test/ServerMain.lean")
  check (control.contains "Std.Async")
    "the affirmative control Tls/Test/ServerMain.lean did not contain Std.Async"
  let handshake ← IO.FS.readFile (root ++ "/Tls/Handshake.lean")
  let importLines := (handshake.splitOn "\n").filter (fun line =>
    let trimmed := line.trimAscii.toString
    trimmed.startsWith "import " || trimmed.startsWith "public import ")
  check (!importLines.isEmpty) "Tls/Handshake.lean carried no import line"
  for line in importLines do
    let trimmed := line.trimAscii.toString
    check (trimmed == "public import Tls.Config" || trimmed == "import Tls.Config")
      s!"Tls/Handshake.lean imports '{trimmed}', expected only Tls.Config"

/-! ## Dispatch -/

private def runCase (options : Options) (server : Std.Async.TCP.Socket.Server) : IO Unit := do
  match options.caseName with
  | "V1-setup-path" => caseV1SetupPath options server
  | "V1-cert-load" => caseV1CertLoad options server
  | "V1-key-load" => caseV1KeyLoad options server
  | "V1-key-check" => caseV1KeyCheck options server
  | "V1-trust" => caseV1Trust options server
  | "V2-preference" => caseV2Preference options server
  | "V2-no-common" => caseV2NoCommon options server
  | "V2-allow-none" => caseV2AllowNone options server
  | "V2-require-missing" => caseV2RequireMissing options server
  | "V2-present-empty" => caseV2PresentEmpty options server
  | "V2-malformed" => caseV2Malformed options server
  | "V3-trusted" => caseV3Trusted options server
  | "V3-missing" => caseV3Missing options server
  | "V3-untrusted" => caseV3Untrusted options server
  | "V3-expired" => caseV3Expired options server
  | "V3-not-yet-valid" => caseV3NotYetValid options server
  | "V3-tampered" => caseV3Tampered options server
  | "V3-malformed" => caseV3Malformed options server
  | "V4-records" => caseV4Records options server
  | "V5-chunked" => caseV5Chunked options server
  | "V6-close" => caseV6Close options server
  | "V6-write-after-shutdown" => caseV6WriteAfterShutdown options server
  | "V6-truncated" => caseV6Truncated options server
  | "V6-shutdown-incomplete" => caseV6ShutdownIncomplete options server
  | "V6-write-after-peer-close" => caseV6WriteAfterPeerClose options server
  | "V7-keyupdate" => caseV7KeyUpdate options server
  | "V8-tickets" => caseV8Tickets options server
  | "V9-tls12" => caseV9Tls12 options server
  | "V9-malformed-hello" => caseV9MalformedHello options server
  | "V10-accessors" => caseV10Accessors options server
  | "V11-released" => caseV11Released options server
  | "V12-reuse" => caseV12Reuse options server
  | "V14-concurrent" => caseV14Concurrent options server
  | other => fail s!"unknown case {other}"

private def emitResult (caseName : String) (result : Except String Unit) : IO UInt32 := do
  match result with
  | .ok () => do
      IO.println s!"{caseName} ok"
      pure 0
  | .error detail => do
      IO.println s!"{caseName} FAIL: {detail}"
      pure 1

private def runDriver (options : Options) : IO (Except String Unit) := do
  try
    if options.caseName == "V13-import" then
      caseV13Import options
    else
      let server ← openListener options
      runCase options server
    pure (.ok ())
  catch error =>
    pure (.error (toString error))

def main (args : List String) : IO UInt32 := do
  match parseOptions args {} with
  | .error message => do
      IO.eprintln s!"tls-server-contract: {message}"
      pure 2
  | .ok options => do
      let result ← runDriver options
      emitResult options.caseName result
