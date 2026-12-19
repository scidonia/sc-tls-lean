# Record-free TLS 1.3 handshake session contract

These are the behavior contracts for the public `Tls.Handshake` client handshake session and its
independent OpenSSL 3.5 QUIC-TLS peer fixture. The scenario IDs are stable.
The fixture is a separate process built on OpenSSL's `SSL_set_quic_tls_cbs` interface, moves
handshake-message bytes (never TLS records) over a test-only framed loopback transport, and shares no
code with the Lean bridge. Credentials are generated under a temporary directory; no private key is
committed, no public network is used, and no external service or model is reached.

## H1 — Client handshake completes against an independent peer with verified certificate and negotiated ALPN

- **Actor:** A consumer driving `Tls.Handshake` as a client handshake session.
- **Boundary:** Public `Tls.Handshake` client session operations (`new`, `drive`, `drain`, `feed`, `free`)
  exchanging handshake message bytes with the independent peer over loopback.
- **Given:** A temporary CA and localhost leaf with SAN `DNS:localhost`; a client `Tls.Handshake.Config`
  with `tls.host = "localhost"`, `caFile` naming the temporary CA, `tls.alpn = #["h2", "http/1.1"]`,
  default cipher suites, and a nonempty `extensionPayload`; the fixture server configured with the leaf
  and key, ALPN selection `h2`, a known nonempty extension-0x39 payload, and the AES-128-GCM-SHA256
  cipher suite.
- **When:** The driver creates the session, repeatedly calls `drive`, drains events, and feeds each peer
  handshake message at the phase tag the fixture supplies until completion, then releases the session.
- **Then (observable outcome):** The handshake completes with no refusal; there is exactly one
  `Event.complete`, carrying `complete.alpn = "h2"`, `complete.suite` equal to the cipher suite the peer
  reports as negotiated for the same handshake, and `complete.extensionPayload = some peerPayload` where
  the bytes equal the fixture's sent extension-0x39 payload; the fixture reports that its own handshake
  completed. No `Event.complete` appears before authentication, and the peer's certificate verified
  against the temporary CA (the same-run positive control for H12).
- **Relational bindings:** `complete.alpn` equals the fixture server's selected ALPN bytes and the fixture
  independently finds that protocol in the ALPN list it parsed from the ClientHello (`alpn_in_offer=1`);
  `complete.suite` equals the cipher suite the fixture reports as negotiated; `complete.extensionPayload`
  equals the distinct nonempty payload the fixture sent in extension 0x39.
- **Why:** Establishes the authenticated positive handshake path and the three completion fields.

## H2 — Outbound drain is phase-tagged handshake-message chunks with no TLS record framing

- **Actor:** A consumer draining a client handshake session.
- **Boundary:** Public `Tls.Handshake` `new`/`drive`/`drain`/`feed` event stream.
- **Given:** A client session configured as in H1 against the independent fixture peer, which waits for
  the client's ClientHello before responding and parses every received chunk as TLS handshake messages.
- **When:** The driver calls `drive`, drains all `Event.output` chunks until the handshake completes,
  feeding peer bytes by phase in between, and stops with the peer's own parsed message stream recorded.
- **Then (observable outcome):** Every drained `Event.output` carries a `Phase` and nonempty bytes; the
  first plaintext chunk begins with a TLS handshake ClientHello message (type 1), with no TLS record
  header (record content type `0x16` is absent at the start, and message length fields consume the
  chunk/message stream without record framing); outbound phases are nondecreasing in TLS phase order
  (`plaintext` before `handshake`, application-phase output only after completion); concatenating the
  chunks per phase parses into a sequence of TLSHandshake messages whose declared lengths exactly
  consume the concatenation; and the peer's parser consumes the same stream cleanly and completes the
  handshake.
- **Relational bindings:** Each output chunk's `Phase` tag equals the phase the fixture records for the
  handshake message it received; the parsed `(phase, type, length)` list of the client's drained output
  equals the fixture's independently parsed `rx_msg` list for the same handshake; the parser's exact
  consumption binds the summed declared lengths to the concatenated byte size.
- **Why:** Pins the record-free, phase-tagged message transport surface and its wire agreement with an
  independent peer.

## H3 — Feed chunking invariance and phase-mismatch refusal leaves the session usable

- **Actor:** A consumer feeding received handshake bytes at TLS phases.
- **Boundary:** Public `Tls.Handshake` `feed(phase, bytes)`, `drive`, and `drain`.
- **Given:** Two identical client sessions configured as in H1 against equivalent independent fixture
  peers (same credentials, ALPN, extension payload, and cipher suite), each peer with its own keylog file
  recording that handshake's traffic secrets; one run feeds each peer message whole, the other feeds the
  same message stream split at every byte boundary (including mid-header and across messages). On the
  fresh whole-feed session, before correct input arrives, the driver attempts `feed(.early, ...)` and a
  wrong-phase `feed(.application, ...)`.
- **When:** The driver feeds peer handshake bytes by phase through the public session, driving and
  draining as it progresses, and compares the whole-feed and byte-split runs.
- **Then (observable outcome):** The whole-feed and byte-split runs both complete and produce equal
  `Event.complete` fields (ALPN, suite, extension payload); each run's every exported secret matches that
  run's own independent peer keylog entry for the same phase and direction label byte-for-byte; the two
  runs' secret event sequences match structurally by ordered `(phase, direction, suite)` and byte length
  (cross-run secret byte equality is not asserted, because two independent handshakes derive different
  random and key-share inputs); and for each run, the outbound concatenated bytes per phase equal the
  bytes that run's peer reports receiving in that phase. The early-phase and wrong-phase feeds return
  `.error (.refused .handshake none)` without queueing bytes or ending the session; the subsequent
  correct-phase feed completes the same handshake on that session.
- **Relational bindings:** The two runs' completion records are compared field by field; their secret
  event sequences are compared structurally by `(phase, direction, suite)` and byte length, while each
  run's secret bytes are bound byte-for-byte to that run's own fixture keylog entry; each run's per-phase
  outbound concatenation is bound byte-for-byte to its own peer's `rx_bytes_<phase>` report; the
  phase-mismatch errors bind the `.handshake` constructor and `alert? = none`, and the post-refusal
  completion binds to the same trusted peer.
- **Why:** Proves feed works across arbitrary chunk boundaries and that a wrong-phase feed is refused
  without corrupting the session.

## H4 — Per-direction secrets carry the negotiated suite and match the independent peer key schedule

- **Actor:** A consumer of `Event.secret`.
- **Boundary:** Public `Tls.Handshake` drain events and the independent peer's OpenSSL keylog for the
  same handshake.
- **Given:** A client session configured with the temporary CA, host `localhost`, ALPN `h2`, extension
  payload, and default cipher suites against a peer configured for AES-128-GCM-SHA256 with a keylog file;
  a second run with `cipherSuites = #[.aes256GcmSha384]` against a peer configured for
  AES-256-GCM-SHA384 with its own keylog file, so both SHA-256 and SHA-384 secret lengths are covered.
- **When:** The driver completes each handshake, drains all events, and reads that peer's keylog file.
- **Then (observable outcome):** The drained `Event.secret` events include handshake and application
  phases for both directions (`clientToServer` and `serverToClient`), every secret carries the negotiated
  suite, and each secret's bytes equal the independent peer's keylog entry for the same phase and
  direction; secret length matches the negotiated suite's hash (32 bytes for SHA-256 suites, 48 bytes for
  SHA-384), and no secret from an unnegotiated suite is emitted.
- **Relational bindings:** Each subject `Secret.phase`/`direction`/`suite`/`bytes` is bound to the
  fixture keylog entry with the matching label (`clientToServer` to `CLIENT_*_TRAFFIC_SECRET`,
  `serverToClient` to `SERVER_*_TRAFFIC_SECRET`, `handshake`/`application` to the handshake/application
  labels) and same suite, comparing bytes directly; `complete.suite` and the fixture's negotiated cipher
  are bound to the expected suite for that run.
- **Why:** Establishes that exported secrets are the real TLS 1.3 key schedule of an independent peer,
  tagged with the negotiated suite.

## H5 — Default cipher-suite offer is exactly the two agreed TLS 1.3 suites

- **Actor:** A consumer using the default `Tls.Handshake.Config`.
- **Boundary:** Public `Tls.Handshake` ClientHello bytes observed by the independent fixture, plus
  `Complete.suite` and `Secret.suite`.
- **Given:** A client `Config` with default `cipherSuites` against a fixture server accepting a mutually
  supported default suite and recording the ClientHello cipher-suite list from the wire bytes and the
  negotiated suite.
- **When:** The driver completes the handshake and drains.
- **Then (observable outcome):** The fixture's parsed ClientHello cipher-suite list equals exactly
  `[TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256]` in that order (protocol IDs `0x1301`,
  `0x1303`); `Event.complete.suite` and every `Secret.suite` equal the fixture's negotiated suite; and
  the handshake completes.
- **Relational bindings:** The parsed wire offer list is bound to the exact two-element ordered list,
  and `complete.suite` plus every `Secret.suite` are bound to the fixture's independently observed
  negotiated suite.
- **Why:** Pins the default offer preference order and its reporting on completion and secrets.

## H6 — Explicit cipher-suite override controls the offer; incompatible peer fails without completion

- **Actor:** A consumer configuring an explicit cipher-suite override.
- **Boundary:** Public `Tls.Handshake.Config.cipherSuites`, the ClientHello wire offer, and the session
  events.
- **Given:** (a) a client with `cipherSuites = #[.chacha20Poly1305Sha256]` against a CHACHA20-POLY1305-
  SHA256-capable fixture server; (b) a client with `cipherSuites = #[.aes128GcmSha256]` against a fixture
  server configured only for AES-256-GCM-SHA384; (c) a client with `cipherSuites = #[]`; and (d) a client
  with `cipherSuites = #[.chacha20Poly1305Sha256]` against a CHACHA-capable server, the positive control.
- **When:** The driver creates and drives each session against its fixture.
- **Then (observable outcome):** (a)/(d) the fixture's parsed ClientHello offer equals exactly `[0x1303]`
  and the negotiated suite is `chacha20Poly1305Sha256`; (b) the fixture reports no mutually offered suite
  (`mutual_suite=0`) and that its handshake failed, the subject session emits no `Event.complete`, and it
  emits no handshake output beyond its initial ClientHello; no client-side typed refusal is asserted for
  (b), because the session has no transport-end or inbound-alert input and the peer fails before sending
  ServerHello bytes (the transport close belongs to the consumer); (c) `new` returns
  `.error (.refused .setup none)` before any handshake byte or peer connection byte.
- **Relational bindings:** The parsed ClientHello offer list is bound to the configured override list;
  the negotiated suite is bound to the peer's selected suite; the absent completion event and the output
  limited to the initial ClientHello are bound to the fixture's observed `mutual_suite=0` failure, with
  (a)/(d) binding completion to the mutually offered suite.
- **Why:** Pins explicit cipher-suite overrides, their exact wire offer, and the observable failure with
  no completion when no suite is mutually offered.

## H7 — Nonempty extension-0x39 payload is sent verbatim and peer payload appears only on authenticated completion

- **Actor:** A consumer setting `Config.extensionPayload` and reading `Complete.extensionPayload`.
- **Boundary:** Public `Tls.Handshake.Config.extensionPayload`, the fixture's ClientHello extension-0x39
  parser, and `Event.complete`.
- **Given:** A client `extensionPayload` set to a known nonempty byte pattern; a fixture server
  configured with a different known nonempty extension-0x39 payload, recording the client's extension
  bytes and withholding its final flight until the driver drains intermediate events.
- **When:** The driver drives, feeds, and drains until completion.
- **Then (observable outcome):** The fixture's parsed ClientHello extension 0x39 payload equals the
  client's configured bytes exactly; before `Event.complete` appears no drained event exposes the peer
  payload; on the single `Event.complete`, `complete.extensionPayload = some peerBytes` equal to the
  bytes the fixture sent exactly. The fixture's parsed client extension is present and nonempty, proving
  the parser did not pass vacuously.
- **Relational bindings:** Fixture-parsed client extension-0x39 bytes are bound byte-for-byte to the
  configured `extensionPayload`; `complete.extensionPayload`'s `some` payload is bound byte-for-byte to
  the exact bytes the fixture sent in extension 0x39 (not mere presence).
- **Why:** Pins opaque local payload transmission and the authenticated-only peer payload exposure.

## H8 — Present-but-empty extension-0x39 is distinguished from absence and local empty sends length zero

- **Actor:** A consumer using the default empty `Config.extensionPayload` and reading the peer payload.
- **Boundary:** Public `Tls.Handshake.Config.extensionPayload` and `Event.complete.extensionPayload`.
- **Given:** A client with default `extensionPayload = #[]`; a fixture server configured to send a present
  extension 0x39 with a zero-length payload and to record the client's ClientHello extension-0x39
  presence and length.
- **When:** The driver completes the handshake and drains.
- **Then (observable outcome):** The fixture observes the client's ClientHello contains extension 0x39
  with length 0 (not omitted); `Event.complete.extensionPayload = some #[]` (present-but-empty), distinct
  from an absent peer payload; the handshake completes.
- **Relational bindings:** The fixture's client-extension presence and length are bound to present with
  length 0; the subject's `complete.extensionPayload` is bound to the `some` constructor with a
  zero-length byte array, not mere truthiness.
- **Why:** Pins the L1 present-but-empty distinction and the always-present local zero-length extension.

## H10 — Empty ALPN client configuration is refused setup before any output

- **Actor:** A consumer creating a client handshake session with no ALPN.
- **Boundary:** Public `Tls.Handshake.new` configuration validation.
- **Given:** A client `Config` with `tls.alpn = #[]` (and a valid CA and host); a same-run control with
  `tls.alpn = #["h2"]`.
- **When:** The driver calls `new` and, if it returns a session, calls `drive` and `drain`.
- **Then (observable outcome):** `new` returns `.error (.refused .setup none)`; no peer connection byte
  and no `Event.output` chunk are produced; the same-run control creates a session and drains a nonempty
  plaintext ClientHello whose ALPN extension contains the offered protocol `h2`.
- **Relational bindings:** The refusal constructor `.setup` with `alert? = none` is bound to the empty
  ALPN configuration; the control's drained ClientHello ALPN offer list is bound to contain `h2`.
- **Why:** Pins the client-role ALPN requirement at creation time, before any handshake byte.

## H11 — Peer that selects no ALPN protocol is refused typed

- **Actor:** A client handshake consumer whose peer ignores ALPN.
- **Boundary:** Public `Tls.Handshake` completion validation against the independent fixture.
- **Given:** A client with `tls.alpn = #["h2"]` against a fixture server configured with no ALPN
  protocols so it selects none; a same-run control against a fixture selecting `h2`.
- **When:** The driver completes, drives, feeds, and drains.
- **Then (observable outcome):** No `Event.complete` is emitted; the session returns
  `.error (.refused .handshake <alert?>)` typed with `Tls.Error.handshake` when the peer selects no
  protocol; the session becomes terminal for subsequent protocol calls; the fixture confirms no protocol
  was selected (`alpn_hex` empty); and the same-run H1-style control with selection `h2` completes with
  `complete.alpn = "h2"`.
- **Relational bindings:** The refusal is bound to the fixture's observed selected-ALPN length 0 and the
  `.handshake` cause; the positive control binds `complete.alpn = "h2"` to the fixture's selected
  protocol.
- **Why:** Pins typed refusal of a peer that does not select an offered ALPN protocol.

## H12 — Verification refusals are typed, expose the outbound alert code, and exclude alert bytes from drain

- **Actor:** A client handshake consumer whose peer fails configured verification.
- **Boundary:** Public `Tls.Handshake.new`/`drive`/`feed`/`drain` and `Error.refused` / `Error.alert?`.
- **Given:** Same-run families, each changing one configuration or peer input: (a) an untrusted CA (peer
  leaf signed by a different CA) against the trusted-CA control; (b) a hostname mismatch (`other.example`
  while the leaf SAN is `localhost`) against the host-match control; (c) a fixture emitting a TLS 1.2
  ServerHello handshake message (no TLS 1.3 supported_versions or 0x39) at plaintext phase against the
  TLS 1.3 control. An independent OpenSSL reference client runs with the same trust and name
  configuration against the same peer to capture the expected outbound alert code for (a) and (b); the
  fixture records no peer byte for setup refusals.
- **When:** The driver creates and drives, feeds, and drains each session.
- **Then (observable outcome):** (a) refusal cause `.untrustedCa`; (b) refusal cause
  `.hostnameMismatch`; (c) refusal cause `.protocolVersion` (or the classified version refusal)
  — each `.error (.refused cause alert)` with no `Event.complete`; `Error.alert?` exposes the last
  outbound alert code and for (a)/(b) equals the independent OpenSSL reference client's captured alert
  code for the same failing configuration; drained output contains only valid TLS handshake messages
  queued before failure and no alert bytes (affirmative control: valid output chunks are present and
  parse as TLSHandshake messages); same-run trusted, host-match, and TLS 1.3 controls complete. No alert
  bytes are injected into `Event.output`.
- **Relational bindings:** The subject refusal `cause` is bound to the specific changed input (untrusted
  CA vs trusted, mismatched host vs match, TLS 1.2 vs TLS 1.3); subject `alert?` is bound to the
  reference OpenSSL client's captured alert code for the same failure; alert-byte absence is checked on
  the parsed handshake-message stream with an affirmative output control.
- **Why:** Pins the shared verification taxonomy, alert-code exposure, and exclusion of alert bytes from
  handshake output with independent reference evidence.

## H13 — Client identity pair setup/load refusals are typed and configured identity is presented

- **Actor:** A client handshake consumer configuring `Config.tls.clientCertFile` and
  `Config.tls.clientKeyFile`.
- **Boundary:** Public `Tls.Handshake.new` validation and loading, and the independent strict peer's
  observed client certificate.
- **Given:** Families: (a) certificate supplied without key and key without certificate; (b) a present
  nonempty malformed certificate file; (c) a present nonempty malformed key file; (d) a valid certificate
  with a different valid private key; (e) a valid complete pair against a fixture server requiring and
  verifying a client certificate against the temporary client CA; (f) neither identity supplied against
  the same strict server.
- **When:** The driver calls `new`, and for (e)/(f) drives the session against the strict peer; the
  fixture records whether a peer handshake byte arrived for setup refusals.
- **Then (observable outcome):** (a) returns typed `.refused .setup` before any peer handshake byte; (b)
  returns `.refused .clientCertificate`; (c) returns `.refused .clientKey`; (d) returns
  `.refused .clientKeyCheck`, all before any peer byte; (e) completes with the fixture-observed client
  certificate subject equal to the configured certificate's subject and the certificate verified; (f)
  yields an observed typed refusal or completion without manufacturing an impossible peer-alert
  assertion (the QUIC-TLS transport exposes outbound alerts only, and peer-side missing-identity
  fail-closed belongs to server-role verification).
- **Relational bindings:** Each error constructor is bound to its specific malformed identity input; the
  positive control binds the fixture-observed certificate subject to the configured certificate file's
  subject and binds completion presence.
- **Why:** Pins identity-pair validation/loading classification and that a configured identity is
  actually presented and verified.

## H14 — NewSessionTicket and resumption are suppressed

- **Actor:** A client handshake consumer with a peer that attempts ticket issuance.
- **Boundary:** Public `Tls.Handshake` events and output with the independent fixture parsing
  ClientHello extensions and injecting a post-handshake NewSessionTicket.
- **Given:** A client with default config; a fixture server records the ClientHello extensions
  (session_ticket / pre_shared_key / psk_key_exchange_modes presence) and later injects a raw
  application-phase NewSessionTicket handshake message at arbitrary splits; a control in the same run
  injects a KeyUpdate message through the same phase/feed path, proving the feed/framing path reaches
  injected post-handshake bytes. In the same run the fixture's ClientHello extension parser — the
  same function that produces the subject ClientHello's `ch_parse_ok`, `ch_ext_35`, and `ch_ext_41`
  values — parses a built-in valid synthetic ClientHello carrying both a session_ticket (35)
  extension and a pre_shared_key (41) extension and reports `control_ch_parse_ok=1`,
  `control_ch_ext_35=1`, and `control_ch_ext_41=1`; it also parses a synthetic control without them
  and reports `control_without_ch_parse_ok=1`, `control_without_ch_ext_35=0`, and
  `control_without_ch_ext_41=0`. The subject ClientHello is parsed by the same function.
- **When:** The driver completes the handshake, drains, feeds the injected ticket bytes at `application`
  phase, calls `drive`/`drain`; then in the control feeds KeyUpdate bytes. The fixture parser controls
  are evaluated in the same run.
- **Then (observable outcome):** The subject ClientHello reports `ch_parse_ok=1` (the actual
  ClientHello parsed cleanly through the extension parser) and reports `ch_ext_35=0` and `ch_ext_41=0`
  as recorded by the fixture, with the absence assertions accepted only when `ch_parse_ok=1` so an
  early-return parse failure cannot satisfy them; the same-run synthetic control reports
  `control_ch_parse_ok=1` and 1 for both extensions through the same parser, and the control-without
  reports `control_without_ch_parse_ok=1` and 0 for both, so the absence markers are proven to detect
  presence on a cleanly parsed ClientHello; psk_key_exchange_modes (extension 45) may be present
  because OpenSSL emits it for TLS 1.3, but it carries no PSK identity; no `Event.output` or other
  event carries a ticket/resumption datum before or after the injected NewSessionTicket; the injected
  ticket produces no visible event and does not create a second completion, while the control
  KeyUpdate at the same phase yields the distinct `Error.keyUpdate`; no resumption API or event
  exists.
- **Relational bindings:** Subject absence values are bound to the fixture parser outputs on the
  actual ClientHello only after `ch_parse_ok=1` confirms a clean parse (clean parse status and
  extension markers from the same parser invocation); the affirmative control values are bound to the
  same fixture parser outputs on the synthetic ClientHello containing extensions 35 and 41 with
  `control_ch_parse_ok=1`, and the control-without outputs to 0 with `control_without_ch_parse_ok=1`,
  so the subject and both controls share one parser; extension 45 presence is observed without being
  treated as a resumption offer (it carries no PSK identity); the injected ticket bytes are bound to
  the fixture's emitted framed type-4 message and produce no event, with the same-run KeyUpdate
  control bound to a visible terminal error on the same feed path.
- **Why:** Pins ticket/resumption suppression on the ClientHello and on post-handshake input, with
  affirmative parser controls proving the absence detector sees present extensions.

## H15 — Application-phase KeyUpdate is a distinct terminal error across all chunk splits

- **Actor:** A client handshake consumer feeding application-phase post-handshake bytes.
- **Boundary:** Public `Tls.Handshake.feed(application, bytes)`, `drive`, `drain`, and terminal state.
- **Given:** A completed H1-style session; the fixture supplies a TLS KeyUpdate handshake message (type
  24, length 1, request_update byte) at application phase, fed whole, one byte at a time, split inside
  the four-byte header, and split between header and body, plus a concatenated stream containing a
  NewSessionTicket message before the KeyUpdate; a same-run control feeds a non-KeyUpdate post-handshake
  message (NewSessionTicket whose body contains byte 24) at the same splits.
- **When:** The driver feeds the application-phase bytes and calls `drive`/`drain`.
- **Then (observable outcome):** Every KeyUpdate split returns `.error .keyUpdate` (the distinct
  constructor, not `.refused .handshake`), `Error.alert? = none`, the session becomes terminal
  (subsequent `feed`/`drive` throw an operation-named `IO.Error`, `drain` returns only events queued
  before the error), and the same assertion holds for every split; the non-KeyUpdate control does not
  produce `.keyUpdate` at the same splits and continues cleanly; no false positive occurs when byte 24
  appears only in a message body payload.
- **Relational bindings:** Each split's feed input bytes are bound to the exact same KeyUpdate message
  bytes sliced at that boundary and bound to the `Error.keyUpdate` constructor; the control message's
  type byte and body are bound to not producing `.keyUpdate` across identical split positions; the
  body-byte-24 control binds the framer's body skip to the declared message length.
- **Why:** Pins deterministic, split-independent KeyUpdate detection that terminates without
  misclassifying payload bytes.

## H16 — Abort clears pending output; release is idempotent and leak-free

- **Actor:** A client handshake consumer discarding a session and releasing it.
- **Boundary:** Public `Tls.Handshake.drive`/`drain`/`abort`/`free` and the native release path.
- **Given:** Two same-run freshly created client sessions against equivalent independent fixture peers:
  the abort-target session is driven once so pending ClientHello output is queued and is not drained
  before abort; the same-run output-detector control session is driven the same way and drained without
  abort to show the detector finds and parses the queued ClientHello (nonempty, type 1, received by its
  own peer). A session refused during handshake and creation, and a completed H1-style session; the
  invocation runs under valgrind in the leak mode.
- **When:** The driver calls `abort` on the abort-target session before any drain, then drains it,
  attempts `feed` and `drive`, calls `free` twice, and attempts `drain`; separately drives, drains, and
  checks the control session nonempty; separately exercises failed creation, a terminal handshake
  refusal followed by `free`, and a completed session followed by `free`.
- **Then (observable outcome):** After `abort`, the abort-target `drain` returns `#[]` (pending output
  cleared by abort, not consumed by an earlier drain), `feed` and `drive` throw `IO.Error` naming
  `Tls.Handshake.feed` / `Tls.Handshake.drive` and the aborted state, and `abort` is idempotent; the
  same-run control's drain is nonempty and parses as a ClientHello, proving the output detector finds
  events when present; `free` twice succeeds without reaching a released handle; `drain` after free
  throws `IO.Error` naming `Tls.Handshake.drain`; valgrind reports no definite or indirect leaks on
  create/abort/free, create/refusal/free, and completed/free paths.
- **Relational bindings:** The abort-target's cleared drain is bound to the same drive-queued output that
  the separate control session's drain shows nonempty and parses as a ClientHello (separate session, so
  abort, not a prior drain, is the only operation that could have cleared the target's queue); each
  `IO.Error` message's operation name is bound to the invoked operation; valgrind leak counts are bound
  to the exercised lifecycle paths.
- **Why:** Pins terminal discard semantics, idempotent release, post-release guards, and leak freedom.

## H18 — Peer selection outside the offered ALPN list is refused typed

- **Actor:** A client handshake consumer whose peer selects an unoffered protocol.
- **Boundary:** Public `Tls.Handshake` completion validation against the independent fixture.
- **Given:** A client with `tls.alpn = #["h2"]`; a fixture server whose OpenSSL ALPN select callback is
  configured to emit a protocol string not in the client's offer (`http/1.1`); a same-run control client
  offering `http/1.1` with the same peer selection.
- **When:** The driver completes, drives, feeds, and drains each session.
- **Then (observable outcome):** No `Event.complete`; the refusal is
  `.error (.refused .handshake <alert?>)` with no alert bytes in drained output, while the fixture
  reports the selected unoffered protocol bytes were not in the ClientHello offer it parsed; the control
  binds offered selection to completion with `complete.alpn = "http/1.1"`.
- **Relational bindings:** The refusal is bound to the fixture's selected unoffered protocol bytes not
  present in the ClientHello offer (`alpn_in_offer = 0`); the control binds completion to the offered
  protocol (`alpn_in_offer = 1`).
- **Why:** Pins typed refusal when the peer selects outside the offered ALPN list, without exposing
  alert bytes.

## H19 — Server handshake completes against independent client with verified peer, ALPN preference, and extension payload

- **Actor:** A consumer driving `Tls.Handshake` as a server handshake session.
- **Boundary:** Public `Tls.Handshake` server session operations (`new`, `drive`, `drain`, `feed`,
  `free`) exchanging handshake message bytes with the independent fixture client over loopback.
- **Given:** A temporary CA, server leaf and key signed by it, and client certificate and key signed
  by the same CA; a server `Tls.Handshake.Config` with `role = .server`,
  `serverCertFile`/`serverKeyFile` naming the server pair, `tls.caFile` naming the temporary CA,
  `tls.host = ""`, `tls.alpn = #["h2", "http/1.1"]`, default cipher suites, and a nonempty
  `extensionPayload`; the fixture client configured with the client certificate and key, the
  temporary CA to verify the server certificate, ALPN offer `#["http/1.1", "h2"]` (its first
  preference differs from the server's), and a known nonempty extension-0x39 payload.
- **When:** The driver creates the server session, drives and feeds the fixture client's handshake
  bytes at the phase tags the fixture supplies until completion, drains events, and releases the
  session.
- **Then (observable outcome):** The handshake completes with no refusal; exactly one
  `Event.complete` carries `complete.alpn = "h2"` (the server's first configured preference that the
  client offered, not the client's first), `complete.suite` equal to the cipher suite the fixture
  client reports as negotiated, and `complete.extensionPayload = some clientPayload` equal to the
  client fixture's sent extension-0x39 bytes; the fixture client reports that it verified the server
  certificate against the temporary CA, sent its configured client certificate, and completed the
  handshake, while the server's configured client-certificate verification accepted it.
- **Relational bindings:** `complete.alpn` is bound to the fixture client's reported selected ALPN
  bytes and to `alpn_in_offer = 1`, while the fixture's parsed ClientHello ALPN offer list begins
  with `http/1.1` and also contains `h2`; `complete.suite` is bound to the fixture's negotiated
  cipher; `complete.extensionPayload` is bound byte-for-byte to the fixture client's sent
  extension-0x39 bytes; the fixture's server-certificate verification result and sent client
  identity are bound to the configured server and client credentials.
- **Why:** Establishes the authenticated server-role positive path, server ALPN preference, and
  completion fields against an independent client.

## H20 — Server outbound drain is phase-tagged handshake-message chunks with no TLS record framing

- **Actor:** A consumer draining a server handshake session.
- **Boundary:** Public `Tls.Handshake` server `new`/`drive`/`drain`/`feed` event stream and the
  fixture client's independent message parser.
- **Given:** A server session and fixture client configured as in H19.
- **When:** The driver drives, drains all `Event.output` chunks while feeding the fixture client's
  bytes by phase, and records the fixture client's parsed message stream.
- **Then (observable outcome):** Every server output chunk has a TLS `Phase` tag and nonempty bytes;
  outbound phases are nondecreasing in TLS order (`plaintext` ServerHello before the `handshake`
  server flight); concatenating the chunks per phase parses as TLSHandshake messages whose declared
  lengths exactly consume the concatenation; no TLS record header (record content type `0x16`)
  appears; the fixture client's parsed `(phase, type, length)` message list equals the subject's
  output message list, its parser consumes the stream cleanly, and the client completes.
- **Relational bindings:** Each output chunk's `Phase` tag equals the phase the fixture records for
  the message it received; the parsed `(phase, type, length)` list of the server's drained output
  equals the fixture client's independently parsed received-message list; the parser's exact
  consumption binds the summed declared lengths to the concatenated byte size; the first plaintext
  message is bound to ServerHello type `2` with no `0x16` record header.
- **Why:** Pins record-free, phase-tagged server output and its wire agreement with an independent
  client.

## H21 — Server feed chunking invariance and phase-mismatch refusal leaves the session usable

- **Actor:** A consumer feeding client handshake bytes at TLS phases to a server session.
- **Boundary:** Public `Tls.Handshake.feed(phase, bytes)`, `drive`, and `drain` on a server session.
- **Given:** Two server sessions configured as in H19 against equivalent fixture clients, each
  client with its own keylog file recording that handshake's traffic secrets; one run feeds the
  client handshake bytes whole, the other feeds the same message stream split at every byte
  boundary (including mid-header and across messages). Before correct input arrives on the fresh
  whole-feed server session, the driver attempts `feed(.early, ...)` and a wrong-phase
  `feed(.application, ...)`.
- **When:** The driver feeds the client bytes by phase, driving and draining as it progresses, and
  compares the whole-feed and byte-split runs.
- **Then (observable outcome):** Both runs complete and produce equal `Event.complete` fields (ALPN,
  suite, extension payload); each run's every exported secret matches that run's own fixture-client
  keylog entry for the same phase and direction label byte-for-byte; the two runs' secret event
  sequences match structurally by ordered `(phase, direction, suite)` and byte length (cross-run
  secret byte equality is not asserted because independent handshakes derive different random and
  key-share inputs); and for each run, the outbound concatenated bytes per phase equal the bytes
  that run's fixture client reports receiving in that phase. The early-phase and wrong-phase feeds
  return `.error (.refused .handshake none)` without queueing bytes or ending the session; the
  subsequent correct-phase feed completes the same handshake on that session.
- **Relational bindings:** The two runs' completion records are compared field by field; their
  secret event sequences are compared structurally by `(phase, direction, suite)` and byte length
  while each run's secret bytes are bound byte-for-byte to that run's own fixture keylog; each
  run's per-phase outbound concatenation is bound byte-for-byte to its own client peer's
  `rx_bytes_<phase>` report; the phase-mismatch errors bind `.handshake` with `alert? = none`, and
  the post-refusal completion binds to the same trusted client.
- **Why:** Proves server feed works across arbitrary chunk boundaries and that a wrong-phase feed
  is refused without corrupting the session.

## H22 — Server per-direction secrets carry negotiated suite and match independent client keylog

- **Actor:** A consumer of server `Event.secret`.
- **Boundary:** Public `Tls.Handshake` drain events and the fixture client's keylog for the same
  handshake.
- **Given:** A server/fixture-client handshake as in H19 with default cipher suite
  AES-128-GCM-SHA256, and a second run with `cipherSuites = #[.aes256GcmSha384]` against a fixture
  client configured for AES-256-GCM-SHA384, each client writing a keylog file.
- **When:** The driver completes each handshake and drains events.
- **Then (observable outcome):** Drained `Event.secret` events include handshake and application
  phases for both directions (`clientToServer` and `serverToClient`); every secret carries the
  negotiated suite; each secret's bytes equal the fixture client's keylog entry for the same phase
  and direction; secret length matches the suite's hash (32 or 48 bytes); and no secret from an
  unnegotiated suite appears.
- **Relational bindings:** Each subject `Secret.phase`/`direction`/`suite`/`bytes` is bound to the
  fixture keylog entry with the matching label (`clientToServer` to `CLIENT_*_TRAFFIC_SECRET`,
  `serverToClient` to `SERVER_*_TRAFFIC_SECRET`, `handshake`/`application` to the handshake or
  application labels) and same suite, comparing bytes directly; `complete.suite` and the fixture's
  negotiated cipher are bound to the expected suite for that run.
- **Why:** Establishes that server-exported secrets are the real TLS 1.3 key schedule of an
  independent client, tagged with the negotiated suite.

## H23 — Server extension-0x39 payload exchange and present-empty distinction

- **Actor:** A consumer configuring server `extensionPayload` and reading
  `Complete.extensionPayload`.
- **Boundary:** Public `Tls.Handshake.Config.extensionPayload`, server `Event.complete`, the fixture
  client's parsed server EncryptedExtensions extension 0x39, and its own sent extension bytes.
- **Given:** Two runs: one with the server's default empty `extensionPayload` and a fixture client
  configured with a known nonempty extension-0x39 payload; another with a known nonempty server
  `extensionPayload` and a fixture client configured to send a present 0x39 extension with a
  zero-length payload. The fixture client records the server's extension-0x39 presence, length, and
  bytes, and its own sent extension-0x39 bytes.
- **When:** The driver completes, drives, feeds, and drains each server handshake.
- **Then (observable outcome):** The fixture client observes server extension 0x39 present with
  length 0 for the empty local payload and with the exact configured bytes for the nonempty local
  payload; for the client's nonempty payload `complete.extensionPayload = some exactClientBytes`,
  and for the client's present-empty payload `complete.extensionPayload = some #[]`; no event before
  `Event.complete` carries the peer payload; and the fixture client's own sent extension is present
  with length 0 or its exact nonempty bytes as configured. Peer absence remains representable as
  `none` in `Option ByteArray`; an OpenSSL 3.5.8 QUIC-TLS client always sends extension 0x39, so the
  live cases cover present-empty and nonempty.
- **Relational bindings:** The fixture-parsed server 0x39 bytes and length are bound byte-for-byte
  and by length to the configured server `extensionPayload` (including length 0); the subject's
  `complete.extensionPayload` is bound byte-for-byte to the fixture client's sent bytes or to the
  `some` zero-length constructor; peer payload exposure is bound to the single `Event.complete`.
- **Why:** Pins opaque server payload transmission, authenticated-only peer payload exposure, and
  the present-empty distinction.

## H24 — Server refuses no common ALPN and empty server ALPN configuration

- **Actor:** A consumer configuring server ALPN against clients with and without a common protocol.
- **Boundary:** Public `Tls.Handshake` server `new`/`drive`/`feed`/`drain` and the fixture client's
  ALPN offer.
- **Given:** (a) server `tls.alpn = #["h2"]` against a fixture client offering only `http/1.1`; (b)
  server `tls.alpn = #["h2"]` against a fixture client offering no ALPN extension; (c) server
  `tls.alpn = #[]`; and (d) a same-run positive control with server `tls.alpn = #["h2"]` against a
  fixture client offering `h2`.
- **When:** The driver creates and drives the server session for each case.
- **Then (observable outcome):** (a) and (b) emit no `Event.complete`; (a) a client offering no
  common protocol, where OpenSSL invokes the server ALPN select callback, returns
  `.error (.refused .handshake (some 120))` typed with `Tls.Error.handshake` and the
  no-application-protocol alert code; (b) a client offering no ALPN extension returns
  `.error (.refused .handshake none)` because OpenSSL neither invokes the ALPN select callback nor
  attempts an outbound alert when the client omits ALPN, and the local completion check refuses with
  no completion; in both (a) and (b) the session is terminal for further protocol calls; (c) `new`
  returns `.error (.refused .setup none)` before any handshake byte; (d) the control completes with
  `complete.alpn = "h2"`.
- **Relational bindings:** The `.handshake` refusal cause is bound to the fixture client's parsed
  offer condition (only `http/1.1` offered, or no ALPN extension offered); in (a) the alert code is
  bound to `no_application_protocol` (`120`) captured from the ALPN select callback; in (b)
  `alert? = none` is bound to OpenSSL not invoking the callback or attempting an outbound alert when
  the client omits ALPN, while the handshake is still refused with no completion; the setup refusal
  is bound to the empty configured `tls.alpn`; the control binds completion ALPN to the common
  offered protocol.
- **Why:** Pins server ALPN preference refusal and creation-time refusal of an empty server ALPN
  list.

## H25 — Server client-certificate verification is fail-closed with typed causes and alert codes

- **Actor:** A consumer running a server session with configured client-certificate trust.
- **Boundary:** Public `Tls.Handshake` server `new`/`drive`/`feed`/`drain` and
  `Error.peerCertificateRequired`, `Error.refused`, and `Error.alert?`.
- **Given:** A server configured as in H19 with `tls.caFile` trusting the temporary client CA; the
  same-run families: (a) the fixture client presents no client certificate; (b) the fixture client
  presents a client certificate signed by a different untrusted CA; (c) the fixture client presents
  a valid client certificate signed by the temporary client CA (positive control). An independent
  OpenSSL reference server configured with the same trust policy records the outbound alert code
  for the missing-identity and untrusted-client-chain configurations.
- **When:** The driver creates and drives, feeds, and drains each server session.
- **Then (observable outcome):** (a) the refusal is `.error (.peerCertificateRequired alert)` with
  `alert?` equal to the reference server's captured alert code for missing client identity and no
  `Event.complete`; (b) the refusal is `.error (.refused .untrustedCa alert)` with alert equal to
  the reference server's captured untrusted-chain alert code and no `Event.complete`; (c) the
  trusted-client control completes. Drained server output before the refusal parses as valid
  TLSHandshake messages and contains no alert bytes (affirmative output control); the same-run
  controls separate the missing, untrusted, and trusted client inputs.
- **Relational bindings:** The refusal constructor is bound to the specific client-identity
  condition; `alert?` is bound to the independent reference server's captured alert code for the
  same trust configuration; no-completion is bound to refusal; alert-byte absence is checked on the
  parsed output with an affirmative nonempty output control.
- **Why:** Pins fail-closed server peer verification, its typed taxonomy, and independent alert-code
  agreement.

## H26 — Server identity/config validation and ignored host

- **Actor:** Consumers creating client or server handshake sessions with role-mismatched configuration
  and server `postHandshakeAuth`.
- **Boundary:** Public `Tls.Handshake.new` and public server session completion/output.
- **Given:** Families: (a) `serverCertFile` present without `serverKeyFile`, `serverKeyFile` present
  without `serverCertFile`, and neither present; (b) a present nonempty malformed server
  certificate file; (c) a present nonempty malformed server key file; (d) a valid server
  certificate with a mismatched valid key; (e) server role with `tls.clientCertFile` and
  `tls.clientKeyFile` present; (f) server role with empty `cipherSuites`; (g) server role with
  nonempty `tls.host = "ignored.example"` against a fixture client that verifies the server
  certificate and completes; (h) an H19-style control with empty host; (i) client role with both
  `serverCertFile` and `serverKeyFile` present, and with a one-sided server credential field, against
  a valid client config; and (j) server role with `tls.postHandshakeAuth = true` against a
  H19-style fixture client, with `tls.caFile` naming the temporary CA so that fail-closed
  client-certificate verification requires a client certificate and expects the handshake-phase
  CertificateRequest (type 13) in the initial server flight, with a same-run
  `tls.postHandshakeAuth = false` control.
- **When:** The driver calls `new` for (a)–(f) and (i), with the fixture peer connected and driven so
  its reports cover any peer bytes; drives the positive controls (g) and (h); and for (j) completes
  the handshake, records the server output and handshake message list, calls `drive`/`drain` after
  completion, sends any post-completion output to the fixture client, and requests another fixture
  turn.
- **Then (observable outcome):** (a), (e), and (f) return `.error (.refused .setup none)` before
  any peer byte; (b) returns `.error .serverCertificate`; (c) returns `.error .serverKey`; (d)
  returns `.error .serverKeyCheck`; all before any handshake byte, with the fixture client's turn
  sent and its parsed received message list and received phase bytes empty as the affirmative
  observation of no subject bytes. (g) and (h) complete and the fixture client verifies the server
  certificate, proving `tls.host` is ignored for the server role. (i) returns
  `.error (.refused .setup none)` before any peer byte for both the both-present and one-sided
  variants, with the fixture server's received message list and phase bytes empty while a same-run
  positive client control through the same fixture and detector produces a ClientHello and phase-0
  bytes. (j) the server with `postHandshakeAuth = true` completes with the expected ALPN and suite;
  in both the true and false configurations the initial handshake flight contains the expected
  handshake-phase CertificateRequest (type 13) for fail-closed client-certificate verification, and
  the fixture client observes that handshake-phase CertificateRequest in its received handshake
  stream; after `Event.complete` no post-completion output event carries a CertificateRequest
  (type 13) and the fixture client observes no post-handshake CertificateRequest; the same-run
  `postHandshakeAuth = false` control completes with identical completion fields and behaves
  identically.
- **Relational bindings:** Each exact error constructor is bound to its specific malformed or
  role-mismatched input; setup and load refusals are bound to the fixture's zero received subject
  messages and zero received phase bytes while its own turn is present (and for (i), to the same-run
  positive control's nonempty ClientHello and phase bytes through the same detector); the host-ignored
  controls bind completion and server-certificate verification to the configured server identity
  regardless of `tls.host`; the fail-closed client-certificate verification configuration
  (`tls.caFile` naming the temporary CA, shared by the true and false controls) is bound to the
  initial server flight's handshake-phase CertificateRequest (type 13) in the parsed server output
  and in the fixture client's received handshake-phase message list; the server
  postHandshakeAuth-ignored result is bound to completion and absence of type-13 CertificateRequest
  messages in post-completion output and in the fixture client's messages received after completion,
  with the true/false completion fields compared field by field.
- **Why:** Pins role-exclusive identity-pair validation, load/check classification, ignored server
  host and `postHandshakeAuth`, and absence of post-completion CertificateRequest.

## H27 — Server NewSessionTicket and resumption are suppressed

- **Actor:** A consumer running a completed server handshake session.
- **Boundary:** Public `Tls.Handshake` server output/events, the driver's server-output TLSHandshake
  parser, and the fixture client's parser over the received server handshake stream.
- **Given:** A completed server handshake as in H19; the fixture client records and parses all
  received server handshake messages and extensions and continues driving and draining after
  completion; in the same run the driver runs its server-output parser on a constructed well-formed
  type-4 NewSessionTicket message and confirms it reports type 4 present, the fixture client's own
  message parser parses the same type-4 control vector and reports type 4, and both parsers parse
  the subject's real server output, which carries no type 4 and carries ServerHello,
  EncryptedExtensions, Certificate, CertificateVerify, and Finished.
- **When:** The driver completes the handshake, drains all events, calls `drive` and `drain` again
  after completion, sends any post-completion output to the fixture client, and requests another
  fixture turn.
- **Then (observable outcome):** No server output chunk or parsed message has TLSHandshake type 4
  (NewSessionTicket), while the same-run type-4 control yields type 4 present through the same
  driver parser and fixture client parser; after completion no event carries a ticket or resumption
  datum or a second completion; the fixture client observes no NewSessionTicket in the stream or in
  its post-completion turn; no resumption state or API is exposed; and the affirmative parser
  controls see the expected non-ticket server handshake messages (including ServerHello,
  EncryptedExtensions, Certificate, CertificateVerify, and Finished) in the same stream.
- **Relational bindings:** Absence of type-4 messages in subject server output is bound to the
  parsed message stream with positive control messages present; presence in the control is bound to
  the same driver parser and the same fixture client parser results on the identical well-formed
  type-4 message bytes; absence of a ticket event or second completion is bound to the drained server
  events after completion; the fixture client's observed message types are bound to its parsed stream
  and its clean parser status.
- **Why:** Pins server-side ticket/resumption suppression and the absence of a resumption surface,
  with affirmative type-4 controls on both parsers.

## H28 — Server application-phase KeyUpdate is a distinct terminal error across chunk splits

- **Actor:** A consumer feeding application-phase KeyUpdate bytes to a completed server session.
- **Boundary:** Public `Tls.Handshake.feed(application, bytes)`, `drive`, and `drain` on a server
  session.
- **Given:** A completed H19-style server session; the fixture client injects a TLS KeyUpdate
  handshake message (type 24, length 1) at application phase, fed whole, byte-at-a-time, split
  inside the four-byte header, split between header and body, and concatenated after another
  post-handshake message; a same-run control injects a non-KeyUpdate post-handshake message whose
  body contains byte 24 at the same splits (the control asserts it is never `.keyUpdate`; OpenSSL
  may refuse an invalid client post-handshake message as `.refused .handshake`).
- **When:** The driver feeds the application-phase bytes and calls `drive` and `drain`.
- **Then (observable outcome):** Every KeyUpdate split returns `.error .keyUpdate` (the distinct
  constructor with `alert? = none`) and the session becomes terminal afterward (later `feed`/`drive`
  throw an operation-named `IO.Error`, and `drain` returns only events queued before the error); the
  non-KeyUpdate control never returns `.keyUpdate` across identical split positions and no false
  positive occurs from byte 24 inside a message body.
- **Relational bindings:** Each split's feed input is bound to the same KeyUpdate message cut at that
  boundary and to the `Error.keyUpdate` constructor; the control message's type, length, and
  body-byte-24 are bound to not producing `.keyUpdate` across the same split positions; payload
  byte-24 binds the framer's body skip to the declared message length.
- **Why:** Pins deterministic, split-independent server-side KeyUpdate detection without
  misclassifying payload bytes.

## H29 — Server abort clears pending output; release idempotent and leak-free

- **Actor:** A consumer discarding a server handshake session and releasing it.
- **Boundary:** Public `Tls.Handshake.drive`/`drain`/`abort`/`free` on a server session and the
  native release path.
- **Given:** Two same-run server sessions against equivalent fixture clients: the abort-target server
  session is fed the fixture client's ClientHello and driven once so pending server handshake output is
  queued and is not drained before abort; the same-run output-detector control server session is fed and
  driven the same way and drained without abort to show the detector finds and parses the queued server
  handshake messages (nonempty). A server session refused at creation or configuration, and a completed
  server session; the invocation runs under valgrind in leak mode.
- **When:** The driver calls `abort` on the abort-target before any drain, then drains it, attempts
  `feed` and `drive`, calls `free` twice, and attempts `drain`; separately feeds, drives, drains, and
  checks the control session nonempty; separately exercises failed creation/configuration and a
  completed server session followed by `free`.
- **Then (observable outcome):** After `abort`, the abort-target `drain` returns `#[]` (pending output
  cleared by abort, not consumed by an earlier drain), `feed` and `drive` throw `IO.Error` naming
  `Tls.Handshake.feed` / `Tls.Handshake.drive` and the aborted state, and `abort` is idempotent; the
  same-run control's drain is nonempty and parses as server handshake messages, proving the output
  detector finds events when present; `free` twice succeeds without touching a released handle; `drain`
  after free throws `IO.Error` naming `Tls.Handshake.drain`; valgrind reports no definite or indirect
  leaks on server create/abort/free, create/refusal/free, and completed/free paths.
- **Relational bindings:** The abort-target's cleared drain is bound to the same drive-queued output
  that the separate control session's drain shows nonempty and parses as server handshake messages
  (separate session, so abort, not a prior drain, is the only operation that could have cleared the
  target's queue); each `IO.Error` message's operation name is bound to the invoked operation;
  valgrind leak counts are bound to the exercised server lifecycle paths.
- **Why:** Pins terminal discard, idempotent release, post-release guards, and leak freedom for the
  server role.

## H30 — Absent peer extension-0x39 payload yields none

- **Actor:** A client handshake consumer driving `Tls.Handshake` against a peer whose
  EncryptedExtensions omits extension 0x39.
- **Boundary:** Public `Tls.Handshake` client `new`/`drive`/`feed`/`drain`/`free` receiving a
  cryptographically valid server handshake flight whose EncryptedExtensions omits extension 0x39.
- **Given:** A client configured with the temporary CA, `tls.host = "localhost"`, ALPN `h2`,
  default cipher suites, and a nonempty local `extensionPayload`; a fixture peer that runs an
  independent OpenSSL 3.5 QUIC-TLS server with the temporary leaf and key and the same ALPN and
  cipher suite to produce the ServerHello, EncryptedExtensions, Certificate, CertificateVerify, and
  Finished messages, records the raw ClientHello and server flight bytes and the server handshake
  traffic secret, removes extension 0x39 from EncryptedExtensions while adjusting the extension-list
  and TLSHandshake lengths, recomputes the server CertificateVerify signature over the modified
  transcript with the server private key using the original signature scheme, and recomputes the
  server Finished verify_data over the modified transcript from the captured server handshake
  traffic secret and the TLS 1.3 finished-key derivation; the fixture reports the unmodified flight
  had extension 0x39 present, the sent flight has extension 0x39 absent with ALPN present, and that
  the recomputed CertificateVerify and Finished are cryptographically valid. Same-run present
  controls use ordinary fixture servers sending a nonempty extension-0x39 payload and a
  present-but-empty extension-0x39 payload through the same client path.
- **When:** The driver creates the client session, drives and feeds the modified server flight by
  TLS phase, drains until completion, and releases; it then runs the same-run nonempty and
  present-empty present controls against their fixture servers. No transport alert or close is
  injected.
- **Then (observable outcome):** The handshake against the modified flight completes with no refusal;
  exactly one `Event.complete` carries `complete.extensionPayload = none` (distinct from the `some
  #[]` present-empty outcome), `complete.alpn = "h2"`, and the suite the fixture reports as
  negotiated; the fixture confirms the sent flight omitted extension 0x39 and included ALPN and that
  its recomputed CertificateVerify and Finished are valid; the same-run nonempty present control
  carries `complete.extensionPayload = some peerPayload` equal to the fixture's exact sent bytes and
  the present-empty control carries `complete.extensionPayload = some #[]` with a zero-length
  fixture extension.
- **Relational bindings:** The subject's `none` constructor is bound to the fixture's recorded
  verified omission of extension 0x39 from the EncryptedExtensions actually fed to the subject
  (fixture reports the parsed extension list of the sent flight excludes 0x0039 and includes 0x0010
  ALPN); `complete.alpn` and `complete.suite` are bound to the fixture's negotiated values; the
  same-run present controls bind `some` byte-for-byte to the fixture's exact sent payload and to the
  zero-length present extension respectively.
- **Why:** Pins the absent-peer branch of `Complete.extensionPayload` against a cryptographically
  valid server flight that omits extension 0x39, distinguished from present-empty and present
  payloads.

## H31 — IP-literal host verification on the handshake client

- **Actor:** A client handshake consumer configuring an IP-literal `tls.host`.
- **Boundary:** Public `Tls.Handshake.new`/`drive`/`feed`/`drain` with `tls.host` an IP literal and
  a fixture server certificate carrying an IP subjectAltName.
- **Given:** A temporary leaf signed by the temporary CA with SAN `IP:127.0.0.1` and matching CN; a
  client configured with `tls.host = "127.0.0.1"`, ALPN `h2`, and the temporary CA; a fixture server
  serving that leaf and reporting its parsed ClientHello extensions (SNI 0x0000 presence) and that
  its served certificate carries SAN `IP:127.0.0.1`. A same-run mismatch control uses the same
  certificate and fixture with client `tls.host = "127.0.0.2"`, and an independent OpenSSL reference
  client configured for the same IP-literal mismatch against the same fixture captures the expected
  outbound alert code.
- **When:** The driver creates and drives/feeds/drains the positive session and the mismatch
  session; the reference client runs against the same fixture before the case.
- **Then (observable outcome):** Positive: the handshake completes, `complete.alpn = "h2"`,
  `complete.suite` equals the fixture's negotiated suite, the fixture reports its served certificate
  carries SAN `IP:127.0.0.1`, and the fixture's parsed ClientHello reports no SNI extension
  (`ch_sni_present = 0`) with its extension parser active (ClientHello parsed cleanly and extension
  0x39 observed). Mismatch: `.error (.refused .hostnameMismatch alert)` with no `Event.complete`,
  the alert code equal to the independent reference client's captured alert code for the same
  IP-literal mismatch, the session terminal for subsequent protocol calls, and the fixture also
  observes no SNI extension for the IP-literal host; the same-run positive control completes.
- **Relational bindings:** Positive completion is bound to the fixture's IP-SAN certificate report
  and to the SNI-absent ClientHello parsed from the same handshake; the mismatch refusal constructor
  and alert are bound to the changed host literal (`127.0.0.2` versus the certificate's
  `127.0.0.1`) and to the independent reference client's captured alert code for that mismatch; the
  terminal-state check binds the post-refusal operation to the refusal.
- **Why:** Pins IP-literal hostname verification through the handshake boundary and confirms an IP
  literal sends no SNI extension.
