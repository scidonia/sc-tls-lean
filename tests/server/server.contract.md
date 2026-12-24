# Server-mode TLS 1.3 record session contract

These are the behavior contracts for the public `Tls.Server` context and record session and their
independent OpenSSL 3.5 client peer fixture. The scenario IDs are stable.

The driver `tls-server-contract` owns the loopback listener and is the only carrier socket; the
library under test owns no socket and imports no concurrency runtime. One or more independent
processes of the fixture `fixtures/server/peer.c` share no code with the Lean bridge and report
their own observations as structured `key=value` lines; the driver may also write a case-specific
structured `key=value` evidence file that the runner checks. Credentials are generated
under a temporary directory for every run; no private key is committed, no public network is used,
and no external service, model, or clock is reached. Timeouts are watchdogs only, never an
assertion. Every case starts with the driver writing `127.0.0.1:<port>\n` to its readiness file and
the runner connecting the peer or peers to that loopback port.

## V1 — Context setup and validation

### V1-setup-path

- **Actor:** A listener creating a server `Tls.Server.Context` before accepting any handshake byte.
- **Boundary:** Public `Tls.Server.Context.new` and its refusal value, observed beside a
  byte-counting loopback connection and two completing controls.
- **Given:** Valid generated server certificate and key, a trusted CA file, and a byte-counting peer
  connection for each refusal row.
- **When:** `Context.new` is called with, in turn: an empty or NUL-carrying server certificate path;
  an empty or NUL-carrying server key path; an empty or NUL-carrying `caFile`; a supplied `caFile`
  with `requireClientCert = false`; an empty, comma-carrying, NUL-carrying, or over-255-byte ALPN
  entry; and an empty ALPN list under `.require`. A complete-pair no-client-auth control and a
  loadable-CA client-auth control then complete handshakes.
- **Then:** Every refusal row returns `.error (.refused .setup none)` and its count-only connection
  observes a zero-byte `connN_bytes` report. Both controls complete with ALPN `h2` selected and the
  peer observing the server's clean `close_notify`.
- **Relational bindings:** Each refusal constructor is bound to its specific malformed configuration
  input; each refusal connection's byte count is bound to zero; the control's selected ALPN equals
  the configured server preference and the peer's reported ALPN; the control's received shutdown
  flag is bound to the server's queued `close_notify`.
- **Why:** Pins the configuration shape and text validation order before any handshake byte.

### V1-cert-load

- **Actor:** A listener creating a `Tls.Server.Context` with an unusable server certificate path.
- **Boundary:** Public `Context.new` and a byte-counting peer connection.
- **Given:** An absent certificate path, an existing mode-000 unreadable certificate file, and a
  present non-PEM malformed certificate file, with a valid server key and ALPN list.
- **When:** `Context.new` is called for each path, then for the valid complete pair control.
- **Then:** Each unusable path returns `.error .serverCertificate` with a zero-byte connection
  report; the complete-pair control completes with ALPN `h2` and a clean close.
- **Relational bindings:** The `serverCertificate` refusal is bound to each unusable certificate
  input; the control's completion is bound to the matching certificate and key pair.
- **Why:** Pins certificate loading refusal before any handshake byte, separate from key refusals.

### V1-key-load

- **Actor:** A listener creating a `Tls.Server.Context` with an unusable server private-key path.
- **Boundary:** Public `Context.new` and a byte-counting peer connection.
- **Given:** An absent key path, an existing mode-000 unreadable key file, and a present non-PEM
  malformed key file, with the valid server certificate and ALPN list.
- **When:** `Context.new` is called for each key path, then for the valid complete pair control.
- **Then:** Each unusable path returns `.error .serverKey` with a zero-byte connection report; the
  complete-pair control completes with ALPN `h2` and a clean close.
- **Relational bindings:** The `serverKey` refusal is bound to each unusable key input; the
  control's completion is bound to the matching pair.
- **Why:** Pins private-key load refusal before any handshake byte.

### V1-key-check

- **Actor:** A listener creating a `Tls.Server.Context` with a valid but mismatched key pair.
- **Boundary:** Public `Context.new` and a byte-counting peer connection.
- **Given:** The valid server certificate paired with a different valid RSA private key, and a
  matching-pair control.
- **When:** `Context.new` is called with the mismatched key, then with the matching pair.
- **Then:** The mismatched pair returns `.error .serverKeyCheck` with a zero-byte connection
  report; the matching pair control completes with ALPN `h2` and a clean close.
- **Relational bindings:** `serverKeyCheck` is bound to the valid-but-mismatched pair; the control
  completion is bound to the matching pair.
- **Why:** Pins key/certificate match failure at context creation instead of a later handshake.

### V1-trust

- **Actor:** A listener creating contexts with client-certificate verification under controlled
  trust-store environment paths.
- **Boundary:** Public `Context.new`, trust-store probing, byte-counting connections, and
  client-certificate control handshakes.
- **Given:** `SSL_CERT_FILE` and `SSL_CERT_DIR` naming absent paths; a trusted CA file; an absent CA
  path; a present non-PEM unloadable CA file; a trusted client certificate and key.
- **When:** `Context.new` is called with `requireClientCert = true` and, in turn, an absent `caFile`;
  an unloadable `caFile`; and no `caFile`; then with the loadable trusted CA and client-auth; then
  with `requireClientCert = false` and no `caFile`.
- **Then:** The three refusal rows return `.error (.refused .setup none)`, `.error (.refused .caFile
  none)`, and `.error (.refused .setup none)` respectively, each on a zero-byte connection. The
  loadable-CA client-auth control completes with `selectedAlpn = some "h2"` and `peerSubject?`
  equal to the configured trusted client certificate's RFC 2253 subject; the peer reports handshake
  completion, a verified server subject `CN=localhost`, ALPN `h2`, and a clean close. The
  no-client-auth control completes on the no-store host without probing the platform store and
  closes cleanly.
- **Relational bindings:** The refusal constructors are bound to the absent, unloadable, and
  missing-store inputs; the client-auth control's `peerSubject?` is bound to the configured
  `--client-subject` derived from the generated trusted client certificate, and its completion is
  bound to the loadable CA file and presented client certificate; the peer's reported server
  subject is bound to the generated server certificate; the no-client-auth control's completion is
  bound to `requireClientCert = false`.
- **Why:** Pins trust loading only for mTLS, the CA-file refusal taxonomy, and no-store host start.

## V2 — ALPN selection and no-ALPN policy

### V2-preference

- **Actor:** A listener completing handshakes with server-preference ALPN.
- **Boundary:** Public `Tls.Server.Context.new` ALPN configuration, `Session.handshake`,
  `Session.selectedAlpn`, and the independent peer's negotiated ALPN report.
- **Given:** Three server preference lists — `h2,http/1.1`, `http/1.1,h2`, and
  `spdy/3,h2,http/1.1` — with client offers whose order differs from the server's for each.
- **When:** Each context completes a handshake with the peer offering the opposite ordering.
- **Then:** The selected protocol is the first configured server entry the client offered
  (`h2`, `http/1.1`, and `spdy/3` respectively); `selectedAlpn` reports that exact entry; the peer
  reports the same negotiated ALPN; each handshake completes and closes cleanly.
- **Relational bindings:** `selectedAlpn` and the peer's reported ALPN are bound to the first
  overlapping configured server entry, not the client's first offer.
- **Why:** Pins server-preference selection and agreement with an independent client.

### V2-no-common

- **Actor:** A listener whose client offers only a protocol outside the server list.
- **Boundary:** Public `Session.handshake`, `Session.selectedAlpn`, and the peer's observed alert.
- **Given:** A server ALPN list `h2` under `.require`; a client offering only `http/1.1`; a
  same-run control client offering `h2`.
- **When:** The driver feeds the refused client's ClientHello and drains the server output; then
  completes the control handshake.
- **Then:** The mismatch is refused `.error .noCommonAlpn (some 120)`; the peer observes fatal alert
  120; `selectedAlpn` is `none`; no completion occurs. The control completes with `h2` selected.
- **Relational bindings:** The `noCommonAlpn` refusal and alert 120 are bound to the unmatched offer;
  the control's selected ALPN is bound to the common protocol.
- **Why:** Pins the dedicated no-common-ALPN refusal and its fatal alert.

### V2-allow-none

- **Actor:** A listener configured with `.allowNone` and an optional empty ALPN list.
- **Boundary:** Public `Context.new`, `Session.handshake`, `Session.selectedAlpn`, and one peer per
  configuration.
- **Given:** A `.allowNone` server with ALPN `h2` and a client omitting ALPN; a `.allowNone` server
  with an empty ALPN list and a client omitting ALPN; the same empty-list server with a client
  offering `h2`; and a `.allowNone` control with ALPN `h2` and a client offering `h2`.
- **When:** Each pair completes or is refused through the public session.
- **Then:** Both absent-ALPN pairs complete with `selectedAlpn = none` and no negotiated peer ALPN;
  the empty-list server refuses an offered protocol as `.error .noCommonAlpn (some 120)`; the peer
  observes alert 120 on that row and clean closes on the completing rows. The control completes with
  `h2`.
- **Relational bindings:** The absent-ALPN completion binds `selectedAlpn = none` and the peer's
  empty ALPN report; the offered-protocol refusal binds `noCommonAlpn` to the empty server list and
  alert 120 to the peer.
- **Why:** Pins the configurable no-ALPN policy and the empty server-preference list behavior.

### V2-require-missing

- **Actor:** A listener configured with `.require` whose client omits the ALPN extension.
- **Boundary:** Public `Session.handshake`, drained output bytes, and the peer's observed alert.
- **Given:** A `.require` server with ALPN `h2`; a client omitting ALPN; a control client offering
  `h2`.
- **When:** The driver feeds the ClientHello, drains output on the refusal, and completes the
  control.
- **Then:** The refusal is `.error .noCommonAlpn (some 120)` before any ServerHello; the drained
  output is exactly the seven-byte plaintext alert record `15030300020278`; the peer observes alert
  120; `selectedAlpn` is `none`. The control completes with `h2`.
- **Relational bindings:** The refusal constructor, the exact alert-record bytes, and the peer's
  alert 120 are all bound to the absent ALPN extension under `.require`.
- **Why:** Pins the ClientHello-callback refusal before ServerHello and its raw wire bytes.

### V2-present-empty

- **Actor:** A listener receiving a raw ClientHello with a present-but-empty ALPN extension.
- **Boundary:** Public `Session.handshake`, the peer's raw ClientHello probe, and parsed server
  alert.
- **Given:** A real ClientHello generated through OpenSSL's memory BIO and patched to carry either a
  zero-length ALPN extension data block or an empty `ProtocolNameList` (`00 00`); server contexts
  under `.allowNone` and `.require`; a valid ALPN control.
- **When:** Each raw probe is sent to its matching policy context and the server output is drained.
- **Then:** Under `.allowNone`, both encodings refuse `.error (.refused .handshake (some 50))` and
  the peer observes alert 50; under `.require`, both refuse `.error .noCommonAlpn (some 120)` and the
  peer observes alert 120; the drained output is the plaintext alert record `15030300020278` on the
  `.require` rows. The control completes with `h2`.
- **Relational bindings:** The zero-length and `00 00` encodings bind to alert 50 and
  `.refused .handshake` under `.allowNone`, and to alert 120 and `.noCommonAlpn` under `.require`;
  the control completion binds to the valid `h2` offer.
- **Why:** Pins the distinction between absent ALPN and malformed present-but-empty encodings.

### V2-malformed

- **Actor:** A listener receiving a raw ClientHello with a malformed nonempty ALPN list.
- **Boundary:** Public `Session.handshake`, the peer's raw ClientHello probe, and parsed server
  alert.
- **Given:** A real ClientHello patched with the malformed ALPN list `00 01 00`; contexts under
  `.allowNone` and `.require`; a valid ALPN control.
- **When:** Each malformed probe is sent and the server output is drained.
- **Then:** Both policies refuse `.error (.refused .handshake (some 50))`; the peer observes alert
  50 on both; the control completes with `h2`.
- **Relational bindings:** The malformed `00 01 00` list binds to alert 50 and `.refused .handshake`
  under both policies; the control binds to the valid offer.
- **Why:** Pins that a malformed nonempty list is not treated as "no ALPN" under either policy.

## V3 — Client-certificate verification

### V3-trusted

- **Actor:** A listener requiring and verifying a client certificate against a trusted CA.
- **Boundary:** Public `Context.new`, `Session.handshake`, `Session.peerSubject?`,
  `Session.selectedAlpn`, and the independent peer presenting a trusted client certificate.
- **Given:** A server context with `requireClientCert = true`, the generated trusted CA as `caFile`,
  and ALPN `h2`; a client certificate with RFC 2253 subject `O=Trusted,CN=client` and its matching
  key, verifying the server against the same CA.
- **When:** The peer completes the mTLS handshake; the driver queries accessors before and after
  completion and closes cleanly.
- **Then:** Before completion `selectedAlpn` and `peerSubject?` are `none`; the handshake completes;
  `selectedAlpn` is `some "h2"`; `peerSubject?` equals the configured client certificate's RFC 2253
  subject `O=Trusted,CN=client`; the peer reports the verified server subject `CN=localhost`, ALPN
  `h2`, and a clean close.
- **Relational bindings:** `peerSubject?` is bound to the generated trusted client certificate's
  RFC 2253 subject; the peer's server subject is bound to the generated server certificate's
  subject; selected ALPN is bound to the configured protocol.
- **Why:** Pins the verified mTLS completion, subject rendering, and accessor timing.

### V3-missing

- **Actor:** A listener requiring a client certificate whose client presents none.
- **Boundary:** Public `Session.handshake`, `Session.peerSubject?`, `Session.selectedAlpn`, and the
  peer's observed alert.
- **Given:** The mTLS server context with the trusted CA; a client without a client certificate; a
  same-config trusted-client control.
- **When:** The server processes the certificate-less client's handshake, then the control's.
- **Then:** The missing certificate is refused `.error .peerCertificateRequired (some 116)`; the
  peer observes alert 116; `peerSubject?` and `selectedAlpn` are `none`; no completion occurs. The
  trusted control completes and reports the configured subject.
- **Relational bindings:** `peerCertificateRequired` and alert 116 are bound to certificate absence;
  the control's subject is bound to the same configured CA and trusted credential.
- **Why:** Pins fail-closed missing-certificate detection and the absence of an unverified subject.

### V3-untrusted

- **Actor:** A listener requiring a client certificate signed by an untrusted CA.
- **Boundary:** Public `Session.handshake`, `Session.peerSubject?`, and the peer's observed alert.
- **Given:** The mTLS server trusting the generated CA; a client certificate signed by a separate
  untrusted CA; the same trusted-client control.
- **When:** The untrusted client handshake is processed, then the control's.
- **Then:** The refusal is `.error .peerCertificateUntrusted (some 48)`; the peer observes alert 48;
  `peerSubject?` is `none`; the control completes with the trusted subject.
- **Relational bindings:** `peerCertificateUntrusted` and alert 48 are bound to the untrusted chain;
  the control binds to the trusted credential differing only in client certificate authority.
- **Why:** Pins chain-verification refusal and alert association.

### V3-expired

- **Actor:** A listener requiring a client certificate that has expired.
- **Boundary:** Public `Session.handshake`, `Session.peerSubject?`, and the peer's observed alert.
- **Given:** The mTLS server trusting the generated CA; an expired client certificate with a key
  matching its public key; the trusted control.
- **When:** The expired client handshake is processed, then the control's.
- **Then:** The refusal is `.error .peerCertificateExpired (some 45)`; the peer observes alert 45;
  `peerSubject?` is `none`; the control completes with the trusted subject.
- **Relational bindings:** `peerCertificateExpired` and alert 45 are bound to the expired validity
  period; the control binds to the trusted credential.
- **Why:** Pins expired-certificate classification and its distinct alert.

### V3-not-yet-valid

- **Actor:** A listener requiring a client certificate whose validity begins in the future.
- **Boundary:** Public `Session.handshake`, `Session.peerSubject?`, and the peer's observed alert.
- **Given:** The mTLS server trusting the generated CA; a not-yet-valid client certificate with
  matching key; the trusted control.
- **When:** The not-yet-valid handshake is processed, then the control's.
- **Then:** The refusal is `.error .peerCertificateExpired (some 42)`; the peer observes alert 42;
  `peerSubject?` is `none`; the control completes with the trusted subject.
- **Relational bindings:** `peerCertificateExpired` and alert 42 are bound to the future validity
  period; the control binds to the trusted credential.
- **Why:** Pins the shared expired constructor with the not-yet-valid alert distinction.

### V3-tampered

- **Actor:** A listener requiring a client certificate whose signature has been tampered.
- **Boundary:** Public `Session.handshake`, `Session.peerSubject?`, and the peer's observed alert.
- **Given:** The mTLS server trusting the generated CA; the trusted client certificate with one
  byte of its DER signature flipped, presented with the matching key; the trusted control.
- **When:** The tampered certificate handshake is processed, then the control's.
- **Then:** The refusal is `.error .peerCertificateInvalid (some 51)`; the peer observes alert 51;
  `peerSubject?` is `none`; the control completes with the trusted subject.
- **Relational bindings:** `peerCertificateInvalid` and alert 51 are bound to the signature-invalid
  certificate; the control binds to the untampered credential.
- **Why:** Pins invalid-verification classification when non-SSL error entries precede the SSL
  verify failure and the whole error queue must be drained.

### V3-malformed

- **Actor:** A listener requiring a client certificate carrying an unsupported critical extension.
- **Boundary:** Public `Session.handshake`, `Session.peerSubject?`, and the peer's observed alert.
- **Given:** The mTLS server trusting the generated CA; a client certificate signed by that CA but
  carrying an unsupported critical extension that OpenSSL parses and verifies as an invalid
  verification path; the trusted control.
- **When:** The malformed-verification client handshake is processed, then the control's.
- **Then:** The refusal is `.error .peerCertificateInvalid alert` whose alert code equals the
  independent peer's observed fatal alert for the same refusal; `peerSubject?` is `none`; the
  control completes with the trusted subject and reports a clean close.
- **Relational bindings:** `peerCertificateInvalid` is bound to the unsupported-critical-extension
  path; the driver's expected alert code and the peer's observed alert are bound to the same
  measured OpenSSL alert for that path; the control binds to the trusted credential.
- **Why:** Pins non-signature invalid verification paths and alert agreement with the peer.

## V4 — Bidirectional application records

### V4-records

- **Actor:** A consumer exchanging application plaintext in both directions after a completed
  handshake.
- **Boundary:** Public `Session.handshake`, `Session.read`, `Session.write`, `Session.takeOutput`,
  and the peer's echo observation.
- **Given:** A server context with ALPN `h2`; an echo peer that sends the deterministic 40,000-byte
  payload `byte i = (i * 31 + 7) mod 256` and compares the echoed bytes; a read-bound schedule of
  100, 1,000, and then 16,384-byte requests.
- **When:** The driver completes the handshake, drains the final flight, reads 40,000 bytes with the
  bound schedule, writes the received bytes back from offset zero, and closes cleanly.
- **Then:** The handshake completes with no output left undrained; each read returns at most its
  requested bound and a short read occurs; the 40,000 bytes equal the deterministic payload in
  order; the write accepts a short count and resumes at `offset + count` until all 40,000 bytes are
  accepted; the peer reports sent 40,000, echoed 40,000, exact match, and a clean close.
- **Relational bindings:** Every read result's length is bound to the requested maximum; the
  accumulated bytes are bound byte-for-byte to the deterministic payload; the peer's echoed bytes
  and count are bound to the same payload; the short write is bound to the accepted count and
  resumed offset.
- **Why:** Pins full-duplex records, partial-write resumption, and read chunk bounds.

## V5 — Feed chunking

### V5-chunked

- **Actor:** A consumer feeding handshake and record ciphertext in one-byte and small chunks.
- **Boundary:** Public `Session.handshake`, `Session.feed`, `Session.takeOutput`, `Session.read`,
  `Session.write`, and two independent echo peers.
- **Given:** A server context with ALPN `h2`; a 512-byte deterministic payload; one peer run whose
  handshake and record ciphertext are read in 1-, 2-, and 3-byte chunks with `takeOutput` drained
  after every call, and a same-run whole-feed control peer.
- **When:** Both runs complete the handshake, exchange the 512-byte payload, write the echo, and
  close cleanly.
- **Then:** Both complete with ALPN `h2` and selected protocol matching the peer report; both
  receive the exact 512-byte deterministic payload and the peer reports an exact echo match and
  clean close; the chunked and whole-feed outcomes agree.
- **Relational bindings:** Each chunked feed is bound to the bytes received on the transport; the
  accumulated payload and echoed bytes are bound byte-for-byte to the deterministic payload; the
  two runs' completions and received payloads are compared equal.
- **Why:** Pins chunk-boundary invariance for handshake and application record feeding.

## V6 — Shutdown, close, and truncation

### V6-close

- **Actor:** A consumer starting write-half shutdown with peer plaintext buffered.
- **Boundary:** Public `Session.shutdown`, `Session.read`, `Session.takeOutput`, and the peer's
  close report.
- **Given:** A completed handshake; the peer waits for a two-byte server trigger, sends the
  plaintext `peer-data`, waits for the server's `close_notify`, then answers with its own.
- **When:** The server writes the trigger, feeds the peer's plaintext record without reading it,
  calls `shutdown`, drains the `close_notify`, then reads the buffered plaintext and the peer's
  `close_notify`.
- **Then:** `shutdown` reports `queued` and queues nonempty `close_notify` output; the read after
  local shutdown returns the already-buffered `peer-data`; the following read reaches `.ok .eof`;
  the peer reports `sent_shutdown=1` and `received_shutdown=1`.
- **Relational bindings:** The first read bytes are bound to the peer's buffered plaintext; the
  later `.ok .eof` is bound to the peer's close_notify; the peer's received shutdown flag is bound
  to the server's queued close_notify.
- **Why:** Pins reads continuing after local shutdown and clean close_notify exchange.

### V6-write-after-shutdown

- **Actor:** A consumer attempting writes after the first `shutdown` call.
- **Boundary:** Public `Session.write`, `Session.shutdown`, `Session.takeOutput`, `Session.feed`,
  `Session.read`, and the peer's received bytes.
- **Given:** A completed handshake; a peer that reads server plaintext until the server's
  `close_notify` and reports the received bytes.
- **When:** The driver writes `before` and drains it, calls `shutdown` and drains `close_notify`,
  then attempts writes at offset zero and at the end offset, feeds an empty ciphertext, reads to the
  peer close, and retries `shutdown`.
- **Then:** The pre-shutdown write succeeds; after shutdown both writes return
  `.error .writeAfterShutdown`, including the end offset; `takeOutput` is empty after the refused
  writes; `feed`, `read`, and retried `shutdown` continue; retried shutdown after the peer close
  reports `queued`; the peer reports exactly `before` and no extra plaintext, with clean close.
- **Relational bindings:** `writeAfterShutdown` is bound to the first-shutdown write half closure;
  the peer's received bytes are bound to the pre-shutdown payload alone; the peer's received
  shutdown flag is bound to the queued close_notify.
- **Why:** Pins write-half closure including end offsets and continued reads.

### V6-truncated

- **Actor:** A consumer whose peer ends the transport without `close_notify`.
- **Boundary:** Public `Session.feed`, `Session.inputEof`, `Session.read`, `Session.takeOutput`, and
  the peer's abrupt-end report.
- **Given:** Two connections in the same invocation under one context: a completed handshake with a
  peer that sends `peer-data` and ends the TCP stream without a TLS `close_notify`; and a
  same-invocation clean-close control connection with a peer that sends `close_notify` and waits for
  the server's `close_notify`.
- **When:** On the abrupt connection, the driver feeds every received byte, reports `inputEof`,
  reads to the terminal refusal on the same read detector, and drains pending output; on the control
  connection, the driver completes the handshake and reads to the terminal end on that same read
  detector, then closes cleanly.
- **Then:** On the abrupt connection `read` delivers `peer-data` and then refuses `.error
  (.refused .truncated alert)`, never `.ok .eof`; any pending output is empty or a 24-byte TLS 1.3
  record starting with `0x17`; the peer reports `sent_shutdown=0`, `received_shutdown=0`, and
  `stream=abrupt`. On the same-run control connection the same read detector reaches `.ok .eof`
  with no received data, the server's `shutdown` queues `close_notify`, and the peer reports
  `sent_shutdown=1`, `received_shutdown=1`, `stream=closed`, and `alert=0`.
- **Relational bindings:** The abrupt connection's `truncated` refusal is bound to the transport end
  without peer `close_notify`; the control connection's `.ok .eof` and clean peer report are bound
  to the peer's `close_notify` and server `close_notify` exchange on the same read detector; the
  two peer reports are contrasted directly inside the same invocation.
- **Why:** Pins truncation classification independent of a zero read return.

### V6-shutdown-incomplete

- **Actor:** A consumer calling `shutdown` before any handshake progress.
- **Boundary:** Public `Session.handshake`, `Session.shutdown`, `Session.takeOutput`, and a
  completed-handshake control.
- **Given:** A fresh session with no peer handshake bytes; a byte-counting connection; a second
  connection completing the handshake with an independent peer.
- **When:** The driver calls `handshake` (reporting `wantInput`), then `shutdown`, then drains
  output; the control completes and calls `shutdown`.
- **Then:** The pre-handshake `shutdown` reports `refused` and queues no output; its connection
  observes zero server bytes. The completed control reports `queued`, sends `close_notify`, and
  closes cleanly.
- **Relational bindings:** The `refused` shutdown and zero-byte connection are bound to the
  pre-handshake state; the control's `queued` shutdown is bound to the completed handshake.
- **Why:** Pins that shutdown before completion never fabricates a close_notify.

### V6-write-after-peer-close

- **Actor:** A consumer writing after receiving the peer's `close_notify` but before its own
  shutdown.
- **Boundary:** Public `Session.read`, `Session.write`, `Session.shutdown`, and the peer's received
  plaintext report.
- **Given:** A completed handshake; a peer that sends `close_notify` first, then reads server
  plaintext until the server's `close_notify`.
- **When:** The driver reads the peer's `close_notify` (`.ok .eof`), writes `late-write`, drains it,
  calls `shutdown`, drains its `close_notify`, then attempts another write.
- **Then:** The read reaches `.ok .eof`; the write before local shutdown is accepted with a positive
  count; the write after local shutdown returns `.error .writeAfterShutdown`; the peer reports the
  exact `late-write` bytes and `received_shutdown=1`.
- **Relational bindings:** The accepted write is bound to the peer-close state before local
  shutdown; the peer's received bytes are bound to `late-write`; the post-shutdown write error is
  bound to the local write-half closure.
- **Why:** Pins the asymmetry between peer close and local shutdown for writes.

## V7 — Transparent KeyUpdate

### V7-keyupdate

- **Actor:** A consumer handling incoming TLS 1.3 KeyUpdate messages after a completed handshake.
- **Boundary:** Public `Session.read`, `Session.write`, `Session.handshake`, `Session.shutdown`,
  `Session.failure?`, `Session.takeOutput`, and the peer's KeyUpdate-sending OpenSSL client.
- **Given:** Five connections to the same context: a not-requested KeyUpdate alone, an
  update-requested KeyUpdate alone, a requested KeyUpdate with `payload` application data in the
  same flight, a not-requested KeyUpdate with `data` application data in the same flight, and a
  requested KeyUpdate followed directly by shutdown.
- **When:** The driver feeds each KeyUpdate flight, checks `failure?`, probes `handshake`, `read`,
  `write`, and `shutdown`, and compares packet sizes and peer observations.
- **Then:** A KeyUpdate alone makes `read` report `wantRead` with no error and no output; a
  requested KeyUpdate is not consumed by a completed `handshake` call (it still reports `complete`
  with no output) and produces no output on `read`; an update-requested answer is piggybacked on
  the next server write (the next write's output exceeds the following identical write's output by
  at least a KeyUpdate record), not on `read` or on `shutdown` (shutdown with a pending requested
  KeyUpdate queues only the 24-byte `close_notify`); KeyUpdate with application data returns that
  data from `read` with no error; `failure?` is always `none`; no KeyUpdate error is produced and
  `Tls.Server.Error` carries no `keyUpdate` constructor. The peer reports the exact server bytes it
  received and a clean close.
- **Relational bindings:** Each `read` outcome is bound to the peer's KeyUpdate flight shape
  (alone versus with data); the write output difference is bound to the requested-KeyUpdate answer;
  the 24-byte shutdown output is bound to `close_notify` alone; the peer's received bytes are bound
  to the server writes.
- **Why:** Pins transparent KeyUpdate handling and deferred answer behavior.

## V8 — Ticket, resumption, and renegotiation suppression

### V8-tickets

- **Actor:** A listener reusing one server context across two independent client connections.
- **Boundary:** Public `Session.handshake`, `Session.shutdown`, `Session.takeOutput`, and the
  independent client's message callback, session callback, and resumption report.
- **Given:** One server context with ALPN `h2`; one client process with a shared SSL_CTX, a client
  session cache, and two connections, saving the first connection's session and offering it on the
  second; message-callback counters for NewSessionTicket and handshake messages, plus outgoing
  handshake-message counters reset before each renegotiation attempt.
- **When:** After each completed TLS 1.3 handshake, the peer attempts a TLS 1.2-style renegotiation
  (`SSL_renegotiate` followed by a second `SSL_do_handshake`, with the socket made nonblocking only
  for that attempt). The driver completes and closes both connections, draining all output and
  checking for post-completion output from a second handshake call.
- **Then:** Both connections complete with ALPN `h2` and clean closes; the peer's message callback
  observes ServerHello and Finished (affirmative parser control), zero NewSessionTicket messages
  and zero new-session callbacks on both connections; the second connection reports `resumed=0`.
  On OpenSSL 3.5.8 the peer observes `SSL_renegotiate` return 0, `SSL_renegotiate_pending` 0, a
  second `SSL_do_handshake` returning 1, and zero sent ClientHello/handshake messages on both
  connections; the driver observes the session still reports `complete` on a second `handshake`
  call with empty output and reaches a clean close with no renegotiation exchange bytes. The
  server drains no post-completion output.
- **Relational bindings:** The zero ticket counts are bound to the affirmative ServerHello/Finished
  observations on the same callback; the second connection's non-resumption is bound to the first
  connection's session being offered on a fresh handshake; the peer's zero sent ClientHello and
  sent handshake-message counters are bound to the queued post-handshake renegotiation attempt;
  the peer's `SSL_renegotiate`/`SSL_renegotiate_pending`/second-handshake results are bound to the
  attempted renegotiation; the driver's completed second handshake, empty output, and clean close
  are bound to the same attempt's absence of wire messages.
- **Why:** Pins ticket suppression, no resumption, no second completion, and renegotiation
  suppression with an independent peer attempt.

## V9 — TLS 1.3 only and malformed ClientHello rows

### V9-tls12

- **Actor:** A listener receiving a TLS 1.2-only client.
- **Boundary:** Public `Session.handshake`, `Session.selectedAlpn`, and the peer's observed alert.
- **Given:** A server context with ALPN `h2`; a client capped to TLS 1.2; a TLS 1.3-only control
  client.
- **When:** The TLS 1.2 handshake is processed, then the control's.
- **Then:** The TLS 1.2 attempt is refused `.error (.refused .protocolVersion (some 70))`; the
  peer observes alert 70; `selectedAlpn` is `none`. The TLS 1.3 control completes with `h2`.
- **Relational bindings:** The `protocolVersion` refusal and alert 70 are bound to the TLS 1.2-only
  offer; the control completion is bound to the TLS 1.3 client.
- **Why:** Pins TLS 1.3 only and the protocol-version alert.

### V9-malformed-hello

- **Actor:** A listener receiving raw malformed ClientHello probes.
- **Boundary:** Public `Session.handshake`, raw peer probes, and parsed server alerts.
- **Given:** Three raw probes: a short one-byte ClientHello body, an empty ClientHello body, and a
  real ClientHello with its signature_algorithms extension removed; a valid TLS 1.3 control.
- **When:** Each probe is sent to the same context and the server output is drained; then the
  control completes.
- **Then:** Each malformed probe is refused `.error (.refused cause alert)` with cause
  `handshake` or `record` and an alert code equal to the code the independent peer parses from the
  server's alert record; `selectedAlpn` and `peerSubject?` are `none`; the valid control completes
  with `h2`.
- **Relational bindings:** Each driver refusal's cause and alert code is bound to the same raw
  probe's peer-observed alert; the control completion is bound to the valid TLS 1.3 ClientHello.
- **Why:** Pins ordinary handshake/record refusals for malformed ClientHello input.

## V10 — Accessors and the failure peek

### V10-accessors

- **Actor:** A consumer reading `selectedAlpn`, `peerSubject?`, and `failure?` across allowed,
  refused, idle, buffered, orderly, abrupt, malformed-record, KeyUpdate, and peer-alert states.
- **Boundary:** Public `Session.selectedAlpn`, `Session.peerSubject?`, `Session.failure?`,
  `Session.read`, `Session.feed`, and six peer flows.
- **Given:** Six connections to one context with ALPN `h2` and no client authentication: an allowed
  peer sending `buffered` then close_notify; an abrupt peer sending `abrupt` then ending without
  close_notify; a connection whose session is fed a malformed record; a KeyUpdate peer; a peer that
  sends a client-encrypted fatal alert (description 80) after completion; and an unmatched-ALPN
  refusal peer.
- **When:** The driver queries the accessors before and after completion, feeds buffered plaintext
  before reading, feeds the malformed record and KeyUpdate, feeds the encrypted alert before any
  read, and observes each terminal outcome.
- **Then:** Before completion both accessors are `none`; after allowed completion `selectedAlpn` is
  `some "h2"` and `peerSubject?` is `none`; `failure?` is `none` while idle, while plaintext is
  buffered, after orderly close, after abrupt truncation, after the malformed record, and after
  KeyUpdate; the buffered read returns `buffered` and the orderly read returns `eof`; the abrupt
  read refuses `truncated`; the malformed record read refuses `record`; the KeyUpdate read reports
  `wantRead`; on the encrypted peer fatal alert, `failure?` returns
  `some (.refused .record (some 80))`, repeats the same value, and the following `read` replays the
  same typed refusal; on refusal both accessors are `none`.
- **Relational bindings:** The peer-alert refusal and its alert 80 are bound to the fixture's
  client-encrypted fatal alert; the buffered plaintext read is bound to the peer's `buffered`
  bytes; the abrupt truncation is bound to the peer's abrupt report; the refusal accessors are
  bound to the unmatched ALPN offer.
- **Why:** Pins accessor timing, the non-consuming failure peek, and replay on read.

## V11 — Post-release errors and idempotent release

### V11-released

- **Actor:** A consumer calling operations after releasing a session or context.
- **Boundary:** Public session operations, `Session.free`, `Context.free`, and
  `Session.new` on a released context.
- **Given:** A completed and cleanly closed session; a session whose handshake is refused; a
  session that ends abruptly; and repeated free calls.
- **When:** After freeing the completed session, the driver invokes every session operation; it
  frees the refused and abrupt sessions repeatedly; then frees the context twice and calls
  `Session.new` on it.
- **Then:** Every post-free session operation other than `free` throws an `IO.Error` naming the
  exact `Tls.Server.<operation>` and the release; a second `Session.free` and `Context.free` do
  nothing; `Session.new` on the released context throws an `IO.Error` naming
  `Tls.Server.Session.new` and the release; freeing sessions after refusal, completion, clean close,
  and abrupt close is safe.
- **Relational bindings:** Each post-free error's message is bound to its exact operation name and
  the release; the safe free paths are bound to the refusal, completion, clean-close, and
  abrupt-close peer reports.
- **Why:** Pins canonical post-release errors and idempotent lifetime.

## V12 — Context reuse and lifetime

### V12-reuse

- **Actor:** A listener reusing one context across sequential and interleaved sessions.
- **Boundary:** Public `Context.new`, `Context.free`, `Session.new`, session operations, and four
  independent peer connections.
- **Given:** One context with ALPN `h2`; a local certificate refusal and a shape refusal for the
  create/refuse/free path; two sequential handshake peers; two interleaved peers where the first
  session is freed after both handshakes and the second performs an application exchange after
  `Context.free`.
- **When:** The driver refuses two contexts, creates and frees an idle session, completes two
  sequential sessions, interleaves the handshakes of two sessions, frees one, frees the context,
  uses the surviving session to exchange `live`, then frees it and repeats the context free.
- **Then:** The two context refusals return their typed errors; both sequential sessions complete
  and close cleanly; both interleaved handshakes complete with `h2`; freeing one interleaved session
  and then the context leaves the other session usable for `read`, `write`, and clean `shutdown`;
  repeated frees are idempotent; `Session.new` on the freed context throws the canonical error.
  The peer reports match each flow, including clean close on the surviving session.
- **Relational bindings:** The surviving session's `live` exchange and clean close are bound to
  the client's echo of `live` after the context and sibling session were freed; the two context
  refusals are bound to their malformed inputs.
- **Why:** Pins context sharing, session survival after `Context.free`, and idempotent release.

## V13 — Library import boundary

### V13-import

- **Actor:** A library consumer importing `Tls.Handshake` without importing `Tls.Server` or the
  root module.
- **Boundary:** The repository source files, `lake env lean tests/server/ImportCheck.lean`, and
  the `Tls.Handshake` public declarations.
- **Given:** The library modules `Tls.lean`, `Tls/Config.lean`, `Tls/Session.lean`,
  `Tls/Handshake.lean`, `Tls/Server.lean`, and `Tls/Policy.lean`; the affirmative control
  `Tls/Test/ServerMain.lean`, which imports `Std.Async`; and `tests/server/ImportCheck.lean`, which
  imports only `Tls.Handshake` and names its public types and operations.
- **When:** The driver searches the library modules for `Std.Async` and `LeanIn`, checks the
  affirmative control contains `Std.Async`, checks `Tls/Handshake.lean` imports only `Tls.Config`,
  and the runner compiles `tests/server/ImportCheck.lean`.
- **Then:** No library module contains `Std.Async` or `LeanIn`; the affirmative control contains
  `Std.Async`; `Tls/Handshake.lean` has at least one import and every import line is `Tls.Config`;
  `ImportCheck.lean` compiles successfully while importing only `Tls.Handshake`.
- **Relational bindings:** The library absence is bound to the affirmative control found by the
  same search detector; `Tls.Handshake` standalone use is bound to the successful compilation of
  the module that imports only it.
- **Why:** Pins the runtime-free library import closure and `Tls.Handshake` usability without
  `Tls.Server`.

## V14 — Concurrent context sharing

### V14-concurrent

- **Actor:** A listener sharing one immutable `Tls.Server.Context` across dedicated OS threads.
- **Boundary:** Public `Context.new`, `Session.new`, session operations, and `Context.free`; one
  sequential control peer and four concurrent worker peers over loopback; and the driver's
  thread-evidence file checked by the runner.
- **Given:** One context with ALPN `h2` and `.require`; a sequential control peer sending its
  seed-0 4096-byte payload; four worker peers each sending its own distinct seeded 4096-byte payload
  (seeds 1, 2, 3, and 4); four dedicated OS-thread workers and a barrier with five participants (the
  main thread plus the four workers).
- **When:** The driver completes the sequential control session on the main thread over the shared
  context, accepts the four worker connections, spawns the four dedicated-thread workers, joins them
  at the barrier, and the workers concurrently call `Session.new` on the same context, complete their
  handshakes, negotiate `h2`, echo their own payloads, close cleanly, and free their own sessions;
  the main thread joins every worker and frees the context.
- **Then:** All five peers report handshake completion, verified subject `CN=localhost`,
  `verify_result=0`, ALPN `h2`, `sent_len=4096`, `echo_len=4096`, `echo_match=1`, `sent_shutdown=1`,
  `received_shutdown=1`, `stream=closed`, and `alert=0`; the control payload matches seed 0; the
  evidence file reports `worker_count=4`, `payload_size=4096`, `barrier_participants=5`, four numeric
  worker thread ids distinct from each other and from `main_thread`; each worker's
  `session_new_thread` and `handshake_thread` equal its `thread`; the four payload seeds are exactly
  1, 2, 3, and 4; every timestamp pair is numeric with `end >= start`; no session errors or
  cross-talk occur; the context is freed after the joins; and `--valgrind` reports zero definite and
  indirect leaks.
- **Relational bindings:** Each worker's `session_new_thread` and `handshake_thread` are bound to its
  `thread` id; all four worker thread ids and `main_thread` are pairwise distinct; each worker's
  `payload_seed` is bound to the distinct payload it echoed and the matching peer process; the
  control payload is bound to seed 0 on the same context; each peer's echo report is bound to its
  own payload and its server subject to the generated certificate; each timestamp's end is bound to
  at least its start.
- **Why:** Pins concurrent `Session.new` and independent per-thread session exchanges on one shared
  immutable context, with a same-invocation sequential control and observed OS-thread identities.
