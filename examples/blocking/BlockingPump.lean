import Tls
import Tls.Policy

/-!
# The reference blocking pump

`BlockingPump` drives one `Tls.Session` over plain blocking `IO` and nothing else: no async monad,
no runtime-specific networking library, and no concurrency package. It is the evidence that a
runtime with only standard input, standard output, and `IO` can carry a verified TLS stream.

## Transport

The runner (`run.sh`) opens a loopback TCP connection to the fixture peer with Bash's `/dev/tcp`
and attaches that socket to this process's descriptors 0 and 1. The pump therefore reads the peer's
TLS records from `IO.getStdin` and writes its own to `IO.getStdout`, which is the only transport it
needs: it opens no socket, spawns no process, and owns no credential. The peer identity verified by
the session is the DNS name `localhost`; the loopback endpoint is the runner's choice.

The pump asks standard input for one byte at a time. A standard stream's `read` in the runtime is
`fread`, which fills the whole requested count before returning, so a larger request would wait at a
TLS flight boundary for bytes the peer has not sent. One byte returns as soon as any byte arrives,
and bytes the C library has already buffered cost no further system call.

## The exchange

The pump runs one of two exchanges, chosen by whether `--request` was given.

* With `--request`, it gates the application write on `Tls.Policy.writeAdmitted`, writes the
  request, reads exactly as many plaintext bytes back, compares them with the request, starts the
  close, drains the queued close notification, and reads until the peer's `close_notify` ends the
  stream. It reports `policy cleanEnd` only when the policy reached that state.
* Without `--request`, it reads the peer's plaintext until the transport ends. A transport end
  without the peer's `close_notify` is reported to the session with `Tls.Session.inputEof`, after
  every received byte has been fed; the next read then refuses the stream as `truncated`. The pump
  checks that the policy reached `truncated` and reports the case without claiming a clean end.

A transport end during the request's own write is treated the same way: the end is recorded in the
policy, `Tls.Session.inputEof` is called, and the remaining bytes are handed to the same read loop,
so the outcome is classified by what `read` reports and by the policy state. It is never reported
as a clean end.

On both paths, every handshake call is followed by a drain of the queued ciphertext, including a
call that reports `complete`, because a completing handshake queues the client's last flight. The
session is freed on every path after it was created.

## Usage

    blockingPump --ca <certificate-authority file> [--request <plaintext>]

The certificate-authority file is added to the platform trust store; the peer is verified as
`localhost`. Diagnostics go to standard error, and standard output carries only TLS records.

## Exit status

* `0`: a verified exchange ended with the peer's `close_notify` (`policy cleanEnd`)
* `1`: the exchange failed, or the stream was truncated
* `2`: the arguments or the session setup were refused

The runner supplies the transport, so the two commands are:

    nix develop -c lake build blockingPump
    nix develop -c bash examples/blocking/run.sh
-/

namespace BlockingPump

/-- How many plaintext bytes one `Tls.Session.read` asks for. -/
private def plaintextReadBytes : Nat := 16384

/-- How many transport bytes one blocking read asks for. One byte is deliberate: see the module
comment on the runtime's `fread`-backed standard streams. -/
private def transportReadBytes : USize := 1

/-- A bound on the driver loops, so a session that never makes progress fails the exchange instead
of spinning. One step consumes at most one received byte or one queued output array. -/
private def pumpFuel : Nat := 1048576

/-- A bound on one application write, so a session that keeps reporting a want fails the
exchange. -/
private def writeFuel : Nat := 1048576

/-- The command line: the required trust anchor and the optional request that selects the echo
exchange. -/
private structure Options where
  ca : String
  request : Option String

/-- The command line while it is being parsed. -/
private structure Parsed where
  ca : Option String := none
  request : Option String := none

private def usage : String :=
  "usage: blockingPump --ca <certificate-authority file> [--request <plaintext>]"

/-- Parse the arguments. `--request` selects the echo exchange; without it the pump observes the
peer's plaintext stream to its end. -/
private partial def parseOptions (args : List String) (parsed : Parsed) :
    Except String Options := do
  match args with
  | [] =>
    match parsed.ca with
    | some ca => pure { ca := ca, request := parsed.request }
    | none => throw "missing --ca <certificate-authority file>"
  | flag :: rest =>
    if flag == "--ca" || flag == "--request" then
      let (value, rest) ← match rest with
        | value :: rest => pure (value, rest)
        | [] => throw s!"{flag} needs a value"
      if value.isEmpty then
        throw s!"{flag} needs a nonempty value"
      else if flag == "--ca" then
        parseOptions rest { parsed with ca := some value }
      else
        parseOptions rest { parsed with request := some value }
    else
      throw s!"unknown argument {flag}"

/-- The name of a session refusal, for a diagnostic. -/
private def describeError : Tls.Error → String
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

/-- The name of a policy state, for a diagnostic. -/
private def describeState : Tls.Policy.State → String
  | .open => "open"
  | .closing => "closing"
  | .cleanEnd => "cleanEnd"
  | .truncated => "truncated"

/-- `Tls.Policy.writeAdmitted` as a value that decides at run time, through the policy's own
equivalence with the open state. The proof erases; what the pump observes is the `isTrue` or
`isFalse` the equivalence yields. -/
private def writeAdmittedDecision (policy : Tls.Policy.State) :
    Decidable (Tls.Policy.writeAdmitted policy) :=
  decidable_of_decidable_of_iff (p := policy = Tls.Policy.State.open)
    (Tls.Policy.writeAdmitted_iff policy).symm

/-- Refuse an application write the policy does not admit. -/
private def requireWriteAdmitted (policy : Tls.Policy.State) : Except String Unit :=
  match writeAdmittedDecision policy with
  | isTrue _ => .ok ()
  | isFalse _ =>
    .error s!"the {describeState policy} stream does not admit an application write"

/-- One result line on standard error, flushed before the process may block or exit. -/
private def report (line : String) : IO Unit := do
  let stderr ← IO.getStderr
  stderr.putStr (line.push '\n')
  stderr.flush

/-- Report a failed exchange and exit `1`. -/
private def fail (message : String) : IO UInt32 := do
  report s!"blockingPump: FAIL: {message}"
  return 1

/-- Send one ciphertext array. Standard output is the transport, so it is flushed before the pump
waits for the peer's answer. -/
private def send (stdout : IO.FS.Stream) (bytes : ByteArray) : IO Unit := do
  unless bytes.isEmpty do
    stdout.write bytes
    stdout.flush

/-- Send every ciphertext array the session has queued, until `Tls.Session.takeOutput` reports
none. -/
private partial def drainOutput (session : Tls.Session) (stdout : IO.FS.Stream)
    (fuel : Nat) : IO Unit := do
  if fuel = 0 then
    throw (IO.userError "the session kept producing ciphertext")
  let bytes ← Tls.Session.takeOutput session
  if bytes.isEmpty then
    pure ()
  else do
    send stdout bytes
    drainOutput session stdout (fuel - 1)

/-- One handshake result. -/
private inductive HandshakeResult where
  | complete
  | failed (message : String)

private instance : Inhabited HandshakeResult := ⟨.complete⟩

/-- Drive the handshake to completion. Every call's queued ciphertext is drained and sent,
including after `complete`; a want for input blocks on one transport byte and feeds it; the
transport's end is reported once with `Tls.Session.inputEof` after every received byte was fed. -/
private partial def pumpHandshake (session : Tls.Session) (stdin stdout : IO.FS.Stream)
    (inputEnded : Bool) (fuel : Nat) : IO HandshakeResult := do
  if fuel = 0 then
    return .failed "the handshake did not complete"
  match ← Tls.Session.handshake session with
  | .error error => return .failed s!"the handshake was refused with {describeError error}"
  | .ok step => do
    drainOutput session stdout pumpFuel
    match step with
    | .complete => return .complete
    | .wantOutput => pumpHandshake session stdin stdout inputEnded (fuel - 1)
    | .wantInput =>
      if inputEnded then
        return .failed "the handshake wanted input after the transport ended"
      let input ← stdin.read transportReadBytes
      if input.isEmpty then do
        Tls.Session.inputEof session
        pumpHandshake session stdin stdout true (fuel - 1)
      else
        match ← Tls.Session.feed session input with
        | .error error =>
          return .failed s!"the handshake was refused a ciphertext with {describeError error}"
        | .ok _ => pumpHandshake session stdin stdout inputEnded (fuel - 1)

/-- Why a read loop stopped. -/
private inductive ReadStop where
  /-- The accumulated plaintext reached the requested count. -/
  | target
  /-- The peer's `close_notify` ended the stream. -/
  | eof
  /-- The transport ended without a `close_notify`, so the session refused the stream. -/
  | truncated
  /-- The session refused the read with another error. -/
  | refused (message : String)
  /-- The loop could not make progress. -/
  | stalled (message : String)

/-- One read loop's result: the plaintext it collected, the policy state after every event it
observed, and why it stopped. -/
private structure ReadResult where
  plaintext : ByteArray
  policy : Tls.Policy.State
  stop : ReadStop

private instance : Inhabited ReadResult :=
  ⟨{ plaintext := .empty, policy := .open, stop := .stalled "no read result" }⟩

/-- Read plaintext until the target count, the stream's end, or a refusal. `collected` accumulates
the plaintext; `policy` carries every event the loop observed, so the caller can compare the final
state with the outcome the session reported. A want for input blocks on one transport byte; when
the transport ends, the session is told once after every received byte was fed, and the following
read reports either the peer's `close_notify` or a truncation. -/
private partial def readLoop (session : Tls.Session) (stdin stdout : IO.FS.Stream)
    (inputEnded : Bool) (policy : Tls.Policy.State) (collected : ByteArray)
    (target : Option Nat) (fuel : Nat) : IO ReadResult := do
  if fuel = 0 then
    return {
      plaintext := collected
      policy := policy
      stop := .stalled "the read did not reach a result"
    }
  match ← Tls.Session.read session plaintextReadBytes with
  | .error .truncated => return { plaintext := collected, policy := policy, stop := .truncated }
  | .error error =>
    return {
      plaintext := collected
      policy := policy
      stop := .refused s!"the read was refused with {describeError error}"
    }
  | .ok .eof =>
    let policy := Tls.Policy.step policy .closeNotify
    return { plaintext := collected, policy := policy, stop := .eof }
  | .ok (.data bytes) => do
    drainOutput session stdout pumpFuel
    let policy := Tls.Policy.step policy .plaintextRead
    let collected := collected ++ bytes
    match target with
    | some size =>
      if collected.size ≥ size then
        return { plaintext := collected, policy := policy, stop := .target }
      else
        readLoop session stdin stdout inputEnded policy collected target (fuel - 1)
    | none => readLoop session stdin stdout inputEnded policy collected none (fuel - 1)
  | .ok .wantWrite => do
    drainOutput session stdout pumpFuel
    readLoop session stdin stdout inputEnded policy collected target (fuel - 1)
  | .ok .wantRead =>
    if inputEnded then
      return {
        plaintext := collected
        policy := policy
        stop := .stalled "the read wanted input after the transport ended"
      }
    else do
      let input ← stdin.read transportReadBytes
      if input.isEmpty then do
        let policy := Tls.Policy.step policy .transportEnd
        Tls.Session.inputEof session
        readLoop session stdin stdout true policy collected target (fuel - 1)
      else
        match ← Tls.Session.feed session input with
        | .error error =>
          return {
            plaintext := collected
            policy := policy
            stop := .refused s!"the read was refused a ciphertext with {describeError error}"
          }
        | .ok _ =>
          let policy := Tls.Policy.step policy .ciphertextFed
          readLoop session stdin stdout inputEnded policy collected target (fuel - 1)

/-- One write result. `ended` means the transport ended first and the rest of the stream was handed
to `readLoop`, whose result is carried out for the same end classification. -/
private inductive WriteResult where
  | complete
  | failed (message : String)
  | ended (result : ReadResult)

private instance : Inhabited WriteResult := ⟨.complete⟩

/-- Encrypt the whole plaintext buffer, advancing the offset by each accepted count. A short count
is normal; a want is served as the session asks for it. If the transport ends while the write is
in flight, the end is recorded in the policy, the session is told with `Tls.Session.inputEof`, and
the remaining stream is read to its end so the caller can classify it from `read`'s outcome and the
policy state rather than from the write's own refusal. -/
private partial def writeAll (session : Tls.Session) (stdin stdout : IO.FS.Stream)
    (policy : Tls.Policy.State) (bytes : ByteArray) (offset : USize) (fuel : Nat) :
    IO WriteResult := do
  if bytes.size ≤ offset.toNat then
    return .complete
  if fuel = 0 then
    return .failed "the write did not accept the buffer"
  match ← Tls.Session.write session bytes offset with
  | .error error => return .failed s!"the write was refused with {describeError error}"
  | .ok (.written count) => do
    drainOutput session stdout pumpFuel
    if count == 0 then
      return .failed "the write accepted no bytes"
    writeAll session stdin stdout policy bytes (offset + count) (fuel - 1)
  | .ok .wantWrite => do
    drainOutput session stdout pumpFuel
    writeAll session stdin stdout policy bytes offset (fuel - 1)
  | .ok .wantRead => do
    drainOutput session stdout pumpFuel
    let input ← stdin.read transportReadBytes
    if input.isEmpty then do
      let policy := Tls.Policy.step policy .transportEnd
      Tls.Session.inputEof session
      let result ← readLoop session stdin stdout true policy .empty none pumpFuel
      return .ended result
    else
      match ← Tls.Session.feed session input with
      | .error error =>
        return .failed s!"the write was refused a ciphertext with {describeError error}"
      | .ok _ =>
        let policy := Tls.Policy.step policy .ciphertextFed
        writeAll session stdin stdout policy bytes offset (fuel - 1)

/-- Classify a read loop's end: a peer `close_notify` is a clean end only when the policy reached
`cleanEnd`, and a transport end without one is a truncation only when the policy reached
`truncated`. The two answers are never inferred from the read alone. -/
private def classifyEnd (result : ReadResult) : IO UInt32 :=
  match result.stop with
  | .eof =>
    if result.policy == .cleanEnd then do
      report s!"blockingPump: clean end: {result.plaintext.size} peer plaintext bytes; policy cleanEnd"
      return 0
    else
      fail s!"the stream ended with policy {describeState result.policy} instead of cleanEnd"
  | .truncated =>
    if result.policy == .truncated then do
      let count := result.plaintext.size
      report s!"blockingPump: truncated: {count} peer plaintext bytes; read refused truncated; policy truncated"
      return 1
    else
      fail s!"the read was refused as truncated but the policy is {describeState result.policy}"
  | .refused message => fail message
  | .stalled message => fail message
  | .target => fail "the read reached a target in an exchange that has none"

/-- The echo exchange: gate the application write on the policy, write the request, read exactly
the echoed plaintext, compare it, start the close, and read until the peer's `close_notify` ends
the stream cleanly. -/
private def echoExchange (session : Tls.Session) (stdin stdout : IO.FS.Stream)
    (policy : Tls.Policy.State) (request : ByteArray) : IO UInt32 := do
  match requireWriteAdmitted policy with
  | .error message => fail message
  | .ok _ =>
    match ← writeAll session stdin stdout policy request 0 writeFuel with
    | .failed message => fail message
    | .ended result => classifyEnd result
    | .complete => do
      let echoed ← readLoop session stdin stdout false policy .empty (some request.size) pumpFuel
      match echoed.stop with
      | .target =>
        if echoed.plaintext != request then
          fail s!"the echo differs: {echoed.plaintext.size} bytes, request is {request.size} bytes"
        else
          match ← Tls.Session.shutdown session with
          | .queued =>
            let closingPolicy := Tls.Policy.step echoed.policy .closeStart
            drainOutput session stdout pumpFuel
            let afterClose ← readLoop session stdin stdout false closingPolicy .empty none pumpFuel
            match afterClose.stop with
            | .eof =>
              if !afterClose.plaintext.isEmpty then
                fail s!"the peer sent {afterClose.plaintext.size} extra plaintext bytes after the echo"
              else if afterClose.policy == .cleanEnd then do
                let count := request.size
                report s!"blockingPump: echo ok: {count} request bytes echoed and compared; policy cleanEnd"
                return 0
              else
                fail s!"the stream ended with policy {describeState afterClose.policy}, not cleanEnd"
            | .truncated => fail "the stream was truncated after the close began"
            | .refused message => fail message
            | .stalled message => fail message
            | .target => fail "the read reached the echo target again after the close began"
          | .wantRead =>
            fail "the close queued no alert: shutdown reported wantRead"
          | .wantWrite =>
            fail "the close queued no alert: shutdown reported wantWrite"
          | .refused =>
            fail "the close queued no alert: shutdown reported refused"
      | .eof =>
        let state := describeState echoed.policy
        fail s!"the stream ended with policy {state} after {echoed.plaintext.size} of {request.size} bytes"
      | .truncated => fail "the stream was truncated before the request was echoed"
      | .refused message => fail message
      | .stalled message => fail message

/-- The observe exchange, used without a request: read the peer's plaintext to the end and classify
it. A peer `close_notify` is a clean end; a transport end without one is a truncation and is never
reported as a clean end. -/
private def observeEnd (session : Tls.Session) (stdin stdout : IO.FS.Stream)
    (policy : Tls.Policy.State) : IO UInt32 := do
  let result ← readLoop session stdin stdout false policy .empty none pumpFuel
  classifyEnd result

/-- Handshake, then run the exchange the command line selected. -/
private def exchange (session : Tls.Session) (stdin stdout : IO.FS.Stream)
    (request : Option ByteArray) : IO UInt32 := do
  match ← pumpHandshake session stdin stdout false pumpFuel with
  | .failed message => fail message
  | .complete =>
    match request with
    | some bytes => echoExchange session stdin stdout .open bytes
    | none => observeEnd session stdin stdout .open

/-- Open the verified session and run the exchange, freeing the session on every path. -/
private def run (options : Options) : IO UInt32 := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  let config : Tls.Config := { host := "localhost", caFile := some options.ca }
  match ← Tls.Session.new config with
  | .error error => do
    report s!"blockingPump: setup was refused with {describeError error}"
    return 2
  | .ok session => do
    try
      let request := options.request.map (fun message => message.toUTF8)
      exchange session stdin stdout request
    finally
      Tls.Session.free session

/-- Parse the command line and run the pump. -/
public def pumpMain (args : List String) : IO UInt32 := do
  if args.head? = some "--help" then
    report usage
    return 0
  match parseOptions args {} with
  | .error message => do
    report s!"blockingPump: {message}"
    report usage
    return 2
  | .ok options => do
    try
      run options
    catch error =>
      report s!"blockingPump: FAIL: the exchange ended with an I/O error: {error}"
      return 1

end BlockingPump

/-- The executable's entry point. The compiler looks for `main` in the root namespace, so the
implementation above is reached through this one line. -/
public def main (args : List String) : IO UInt32 :=
  BlockingPump.pumpMain args
