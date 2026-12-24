/*
  The OpenSSL session bridge for `sc-tls`.

  This file is a buffer bridge and nothing else. Each record-stream session is one OpenSSL client object over a
  pair of memory BIOs: the caller feeds received ciphertext with `sctls_feed`, reads plaintext with `sctls_read`,
  and sends whatever `sctls_take_output` reports as the session's outbound ciphertext. The handshake section
  below adds record-free TLS 1.3 handshake sessions (`sctls_hs_*`) over OpenSSL's QUIC-TLS callbacks: the caller
  feeds handshake message bytes by TLS phase, drives the handshake, and drains phase-tagged handshake message
  chunks, per-direction traffic secrets, and the authenticated completion event. No function here opens a socket,
  reads one, waits on one, or calls back into Lean. The only Lean symbols it touches are the runtime's value
  constructors, because the result of each call is a Lean value.

  Verification has no off switch. A session loads the platform's trust store, described under "The platform trust
  store" below, and, when the caller supplies one, adds the caller's certificate-authority file to that
  same store. A supplied path where no file exists names no anchor and is refused as `setup`, while a file that
  exists but cannot be read or loaded is refused as `caFile`; either refusal happens before any handshake byte is
  produced. Record-stream sessions (`Tls.Session`) require a peer certificate, require TLS 1.2 or later, and pin
  the configured name as the verification identity: an IP literal is compared as an address and is sent without
  SNI, and a host name is compared as a host name and also sent as SNI. Record-free handshake sessions
  (`Tls.Handshake`) use the same trust-store and `caFile` policy but require TLS 1.3 only: the client role
  verifies the peer certificate and hostname/IP identity with the same IP no-SNI and host-name SNI rules, while
  the server role requires and verifies a client certificate with no hostname check. A completed handshake is
  therefore the only way `sctls_handshake` reports `complete`, and a refusal is reported as the typed check that
  refused the peer rather than as a message to be parsed.

  A client identity is optional for a record-stream session and the handshake client role, and arrives as a PEM
  certificate and matching PEM private key. Both paths must be supplied together; supplying exactly one is
  refused as `setup`. The certificate is loaded into the session context, the private key is loaded beside it, and
  OpenSSL's check that the key matches the certificate runs before any handshake byte; a failure at each step is
  refused as `clientCertificate`, `clientKey`, or `clientKeyCheck`. A session in either of those roles with
  neither path presents no identity. For the record-stream session, a peer that demands one is observed on the
  read path: only the TLS 1.3 `certificate_required` alert, OpenSSL reason 1116, is reported as
  `clientIdentityRequired`. The TLS 1.2 alert carries no dedicated reason and is reported as `handshake`. The
  handshake server role requires its own `serverCertFile`/`serverKeyFile` pair and refuses the client identity
  fields.

  For the record-stream session, post-handshake authentication is opt-in for the same per-session configuration.
  When the caller enables it, the session asks OpenSSL to advertise the TLS 1.3 `post_handshake_auth` extension
  before the first handshake call, so a TLS 1.3 peer may send a CertificateRequest after the handshake. The read
  path processes that request and answers it from the configured identity, queuing the answer as output; a
  session with no identity reports the peer's `certificate_required` alert through the same
  `clientIdentityRequired` mapping as the initial handshake. With the flag off the extension is absent, so a
  peer's supported post-handshake request fails on the peer's side before anything is sent. The handshake client
  role sets the same extension when the flag is enabled, while the handshake server role ignores the flag.

  ALPN is configured per session from the caller's comma-separated list, encoded here into the wire form the
  extension carries, and that exact wire offer is retained for the life of the session. A nonempty protocol the
  peer selected is accepted only when it is valid UTF-8 and equals one complete offered protocol; any other
  selection refuses the handshake as `handshake`. `sctls_alpn_selected` reports a selection the same predicate
  accepts, and reports none when the peer selected nothing, including a peer that ignores the extension.

  The host in the client roles, the optional certificate-authority path, the optional identity paths, and the
  ALPN list reach C-string entry points that stop at the first NUL, so a Lean string carrying an embedded NUL
  cannot be represented without truncating it. Each of those inputs a session consumes is measured by its content
  length and refused as `setup` before any C-string call uses it.

  End of stream is the peer's to prove. `sctls_input_eof` reports that the transport has ended; `sctls_read`
  accepts an end only when the peer's close_notify arrived. A transport that stops mid-stream is reported as a
  truncated stream instead of an orderly close, so a cut connection cannot be presented to the caller as a clean
  end.

  The server record session section (`sctls_srv_*`) is the server-side peer of the record-stream session. A
  validated immutable context (`sctls_srv_ctx_new` / `sctls_srv_ctx_free`) carries one `SSL_CTX` over the OpenSSL
  server method with TLS 1.3 as both minimum and maximum, an optional fail-closed client-certificate verification
  mode, an ALPN preference list and no-ALPN policy, and an atomically reference-counted wrapper that sessions
  retain until their own release. Each session (`sctls_srv_new` and the session entry points) owns one `SSL`
  object over two memory BIOs in the accept state, reads and writes application plaintext, and reports clean
  `close_notify` versus truncation, write-half shutdown, and the verified client subject in RFC 2253 form. A
  per-SSL alert state box attached through one process-global `SSL_get_ex_new_index` slot lets the info callback
  record the last outbound alert and last inbound fatal peer alert without sharing state between sessions. Server
  refusals use the `Tls.Server.Error` tags below; the existing client and handshake tags are unchanged.

  A handle is not thread-safe and is not shared: one caller serializes every call on one handle, and may drive
  one direction at a time. `sctls_new`, `sctls_hs_new`, and `sctls_srv_new` are the only producers of a handle,
  and `sctls_free`, `sctls_hs_free`, and `sctls_srv_free` are the only places that release one; a server context
  handle is produced by `sctls_srv_ctx_new` and released by `sctls_srv_ctx_free`. Every allocation is released on
  every path, including every setup failure.

  ## The Lean value interface

  Results are Lean values, so the constructor tags below are part of the interface and must stay in step with the
  Lean declarations that interpret them. `Except` and `Option` use their core tags: `Except.error` is 0,
  `Except.ok` is 1; `Option.none` is 0, `Option.some` is 1. The bridge's own declarations are numbered as
  follows, and the Lean module declares them in exactly this order.

    Error                   tag   meaning
    caFile                  0     the configured certificate-authority file could not be loaded
    untrustedCa             1     the peer's chain did not verify to a trusted anchor
    hostnameMismatch        2     the peer's certificate does not name the configured host
    protocolVersion         3     the peer does not speak the version the session requires (TLS 1.2 or later
                                   for record-stream sessions, TLS 1.3 for handshake sessions)
    truncated               4     the transport ended without the peer's close_notify
    record                  5     the TLS record layer failed
    allocation              6     native state could not be allocated
    setup                   7     a configuration step before the handshake was refused
    handshake               8     the handshake failed for a reason not classified above
    clientCertificate       9     the configured client certificate file could not be loaded
    clientKey               10    the configured client private-key file could not be loaded
    clientKeyCheck          11    the configured client private key does not match the certificate
    clientIdentityRequired  12    the peer required a client identity the session did not present; only the
                                   TLS 1.3 certificate_required alert (reason 1116), never the TLS 1.2 alert

    HandshakeStep           tag   meaning
    complete                0     this client's local handshake finished and configured peer verification passed;
                                 not the peer accepting the client's identity
    wantInput               1     more ciphertext must be fed before the handshake can advance
    wantOutput              2     ciphertext was produced and must be sent before the handshake can advance

    ReadOutcome             tag   meaning
    data(bytes)             0     plaintext bytes
    eof                     1     the peer's close_notify was received
    wantRead                2     more ciphertext must be fed
    wantWrite               3     ciphertext was produced and must be sent

    WriteOutcome            tag   meaning
    written(bytes)          0     the leading count of the buffer was accepted
    wantRead                1     input must arrive before the write can continue
    wantWrite               2     output must be sent before the write can continue

    ShutdownOutcome         tag   meaning
    queued                  0     this side's close_notify is queued; take it with sctls_take_output
    wantRead                1     no close_notify was queued; the same call may be retried after input
    wantWrite               2     no close_notify was queued; retry after draining output
    refused                 3     no close_notify will be produced by this session

    Tls.Server.Error        tag   meaning
    refused(error, alert)   0     shared Tls.Error classification plus associated alert; heap constructor with
                                  one Option UInt8 object field and one scalar Tls.Error tag byte
    serverCertificate       1     server certificate file could not be loaded (boxed nullary constructor)
    serverKey               2     server private-key file could not be loaded (boxed nullary constructor)
    serverKeyCheck          3     server private key does not match the server certificate (boxed nullary)
    noCommonAlpn(alert)     4     no acceptable ALPN protocol; heap constructor with one Option UInt8 field
    peerCertificateRequired 5     required client certificate absent (alert field)
    peerCertificateUntrusted 6    client chain did not verify to a trusted anchor (alert field)
    peerCertificateInvalid  7     client certificate malformed or otherwise invalid (alert field)
    peerCertificateExpired  8     client certificate expired or not yet valid (alert field)
    writeAfterShutdown      9     write attempted after write-half shutdown began (boxed nullary constructor)

    AlpnPolicy              tag   meaning
    allowNone               0     a client offering no ALPN extension completes with no selection
    require                 1     an ALPN protocol must be negotiated

    Tls.Server entry points: sctls_srv_ctx_new, sctls_srv_ctx_free, sctls_srv_new, sctls_srv_handshake,
    sctls_srv_feed, sctls_srv_input_eof, sctls_srv_take_output, sctls_srv_read, sctls_srv_write,
    sctls_srv_shutdown, sctls_srv_selected_alpn, sctls_srv_peer_subject, sctls_srv_failure, sctls_srv_free.

A shutdown outcome reports what OpenSSL actually queued, not what the caller hoped for. A session that has not
completed its handshake refuses a shutdown, and so does one whose protocol state is in the middle of another
operation; in both cases the caller must report an abrupt end rather than a clean close. A transport that has
already lost part of a record cannot be repaired by any later alert, so no outcome here can make that stream
clean.
*/

#include <lean/lean.h>
#include <openssl/core_dispatch.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509err.h>
#include <openssl/x509v3.h>
#include <openssl/x509_vfy.h>
#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* OpenSSL 3.5.0 is required for `SSL_set_quic_tls_cbs`, the message-level handshake surface the record-free
   handshake session drives. */
#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "sc-tls requires OpenSSL 3.5.0 or later for SSL_set_quic_tls_cbs"
#endif

/* Largest buffer handed to one `SSL_read`/`SSL_write`/BIO transfer, because the OpenSSL entry points take an
   `int` length. */
#define SCTLS_IO_LIMIT (1024 * 1024)

/* Constructor tags for `Error`, in the order documented above. */
enum {
  SCTLS_ERROR_CA_FILE = 0,
  SCTLS_ERROR_UNTRUSTED_CA = 1,
  SCTLS_ERROR_HOSTNAME_MISMATCH = 2,
  SCTLS_ERROR_PROTOCOL_VERSION = 3,
  SCTLS_ERROR_TRUNCATED = 4,
  SCTLS_ERROR_RECORD = 5,
  SCTLS_ERROR_ALLOCATION = 6,
  SCTLS_ERROR_SETUP = 7,
  SCTLS_ERROR_HANDSHAKE = 8,
  SCTLS_ERROR_CLIENT_CERTIFICATE = 9,
  SCTLS_ERROR_CLIENT_KEY = 10,
  SCTLS_ERROR_CLIENT_KEY_CHECK = 11,
  SCTLS_ERROR_CLIENT_IDENTITY_REQUIRED = 12
};

/* Constructor tags for `Tls.Server.Error`, in the order documented above, and for `AlpnPolicy`. */
enum {
  SCTLS_SRV_ERROR_REFUSED = 0,
  SCTLS_SRV_ERROR_SERVER_CERTIFICATE = 1,
  SCTLS_SRV_ERROR_SERVER_KEY = 2,
  SCTLS_SRV_ERROR_SERVER_KEY_CHECK = 3,
  SCTLS_SRV_ERROR_NO_COMMON_ALPN = 4,
  SCTLS_SRV_ERROR_PEER_CERTIFICATE_REQUIRED = 5,
  SCTLS_SRV_ERROR_PEER_CERTIFICATE_UNTRUSTED = 6,
  SCTLS_SRV_ERROR_PEER_CERTIFICATE_INVALID = 7,
  SCTLS_SRV_ERROR_PEER_CERTIFICATE_EXPIRED = 8,
  SCTLS_SRV_ERROR_WRITE_AFTER_SHUTDOWN = 9
};

enum {
  SCTLS_SRV_ALPN_ALLOW_NONE = 0,
  SCTLS_SRV_ALPN_REQUIRE = 1
};

/* Constructor tags for the `Tls.Handshake.Error` carrier. `refused` carries a `Tls.Error` tag as a scalar
   uint8 field and an `Option UInt8` alert object, in the layout Lean compiles for that mixed inductive;
   `keyUpdate`, `serverCertificate`, `serverKey`, and `serverKeyCheck` are boxed nullary scalar constructors,
   and `peerCertificateRequired` carries one `Option UInt8` alert object. Constructor tags for `Phase`, `Role`,
   `Direction`, and `CipherSuite` match the enum-like tags used by the handshake event builders below. */
enum {
  SCTLS_HS_ERROR_REFUSED = 0,
  SCTLS_HS_ERROR_KEY_UPDATE = 1,
  SCTLS_HS_ERROR_SERVER_CERTIFICATE = 2,
  SCTLS_HS_ERROR_SERVER_KEY = 3,
  SCTLS_HS_ERROR_SERVER_KEY_CHECK = 4,
  SCTLS_HS_ERROR_PEER_CERTIFICATE_REQUIRED = 5
};

enum {
  SCTLS_HS_PHASE_PLAINTEXT = 0,
  SCTLS_HS_PHASE_EARLY = 1,
  SCTLS_HS_PHASE_HANDSHAKE = 2,
  SCTLS_HS_PHASE_APPLICATION = 3
};

enum {
  SCTLS_HS_DIRECTION_CLIENT_TO_SERVER = 0,
  SCTLS_HS_DIRECTION_SERVER_TO_CLIENT = 1
};

enum {
  SCTLS_HS_SUITE_AES128_GCM_SHA256 = 0,
  SCTLS_HS_SUITE_CHACHA20_POLY1305_SHA256 = 1,
  SCTLS_HS_SUITE_AES256_GCM_SHA384 = 2
};

enum {
  SCTLS_HS_ROLE_CLIENT = 0,
  SCTLS_HS_ROLE_SERVER = 1
};

enum {
  SCTLS_HS_EVENT_OUTPUT = 0,
  SCTLS_HS_EVENT_SECRET = 1,
  SCTLS_HS_EVENT_COMPLETE = 2
};

/* Constructor tags for `HandshakeStep`, `ReadOutcome` and `WriteOutcome`, in the order documented above. */
enum {
  SCTLS_HANDSHAKE_COMPLETE = 0,
  SCTLS_HANDSHAKE_WANT_INPUT = 1,
  SCTLS_HANDSHAKE_WANT_OUTPUT = 2
};

enum {
  SCTLS_READ_DATA = 0,
  SCTLS_READ_EOF = 1,
  SCTLS_READ_WANT_READ = 2,
  SCTLS_READ_WANT_WRITE = 3
};

enum {
  SCTLS_WRITE_WRITTEN = 0,
  SCTLS_WRITE_WANT_READ = 1,
  SCTLS_WRITE_WANT_WRITE = 2
};

enum {
  SCTLS_SHUTDOWN_QUEUED = 0,
  SCTLS_SHUTDOWN_WANT_READ = 1,
  SCTLS_SHUTDOWN_WANT_WRITE = 2,
  SCTLS_SHUTDOWN_REFUSED = 3
};

/* One record-stream TLS session: its client context, its one session object, the name the session verifies, and
   the ALPN offer it sent. The offer is retained so a peer's selection can be checked against the protocols the
   session actually offered; `complete` records that the handshake finished and that check passed. */
typedef struct {
  SSL_CTX *ctx;
  SSL *ssl;
  char *host;
  unsigned char *alpn_offer;
  size_t alpn_offer_length;
  int complete;
  /* A terminal refusal `sctls_failure` observed and classified, replayed before the next `SSL_read`.
     `failure_recorded` stays 0 until a peek reaches a terminal break: a fatal alert, an unexpected end, or a
     terminal record failure. `failure_alert` marks the fatal alert, the only one `failure?` reports. */
  int failure_recorded;
  unsigned failure_tag;
  int failure_alert;
} sctls_session;

/*! ## Lean value construction

Lean has three runtime shapes among the result types here, and the bridge must build each in its own shape:

- `Tls.Error` and `HandshakeStep` have only constructors without fields, so Lean represents a value as a boxed
  constructor index (`lean_box`). This is also how the compiler reads them back: `lean_unbox` on the payload of
  an `Except`.
- `ReadOutcome`, `WriteOutcome` and `Option` mix constructors with and without fields, so every value is a heap
  constructor object (`lean_alloc_ctor`).
- `WriteOutcome.written` carries one `USize`, which Lean stores as a scalar field of the constructor object.
- The session handle is a `USize` payload of `Except.ok`, so it is a boxed scalar (`lean_box_usize`). */

/* A boxed constructor index, for a type whose constructors all lack fields. */
static lean_object *sctls_box_enum(unsigned tag) { return lean_box(tag); }

/* A heap constructor with no fields, for a type that also has constructors with fields. */
static lean_object *sctls_mk_ctor(unsigned tag) { return lean_alloc_ctor(tag, 0, 0); }

/* `Except.error (Error tag)`. */
static lean_object *sctls_mk_except_error(unsigned tag) {
  lean_object *result = lean_alloc_ctor(0, 1, 0);
  lean_ctor_set(result, 0, sctls_box_enum(tag));
  return result;
}

/* `Except.ok value`, taking ownership of `value`. */
static lean_object *sctls_mk_except_ok(lean_object *value) {
  lean_object *result = lean_alloc_ctor(1, 1, 0);
  lean_ctor_set(result, 0, value);
  return result;
}

/* `Option.none`. */
static lean_object *sctls_mk_option_none(void) { return sctls_mk_ctor(0); }

/* `Option.some (Error tag)`. */
static lean_object *sctls_mk_option_error(unsigned tag) {
  lean_object *some = lean_alloc_ctor(1, 1, 0);
  lean_ctor_set(some, 0, sctls_box_enum(tag));
  return some;
}

/* `ReadOutcome.data bytes`, taking ownership of `bytes`. */
static lean_object *sctls_mk_read_data(lean_object *bytes) {
  lean_object *outcome = lean_alloc_ctor(SCTLS_READ_DATA, 1, 0);
  lean_ctor_set(outcome, 0, bytes);
  return outcome;
}

/* `WriteOutcome.written count`: constructor 0, whose one `USize` field is a scalar field. */
static lean_object *sctls_mk_write_written(size_t count) {
  lean_object *outcome = lean_alloc_ctor(SCTLS_WRITE_WRITTEN, 0, sizeof(size_t));
  lean_ctor_set_usize(outcome, 0, count);
  return outcome;
}

/* A `ByteArray` holding a copy of `size` bytes. */
static lean_object *sctls_mk_byte_array(const unsigned char *data, size_t size) {
  lean_object *array = lean_alloc_sarray(1, size, size);
  if (size > 0) {
    memcpy(lean_sarray_cptr(array), data, size);
  }
  return array;
}

/* An `IO` result carrying `value`, or one carrying a typed `Except` error. */
static lean_object *sctls_io_ok(lean_object *value) { return lean_io_result_mk_ok(value); }

static lean_object *sctls_io_error(unsigned tag) {
  return lean_io_result_mk_ok(sctls_mk_except_error(tag));
}

static lean_object *sctls_io_unit(void) { return lean_io_result_mk_ok(lean_box(0)); }

/*! ## OpenSSL diagnostics */

/* What the queue of OpenSSL errors below the failed call says about the refusal. */
typedef struct {
  int empty;             /* the queue held nothing */
  int version;           /* a protocol-version refusal is present */
  int unexpected_eof;    /* the peer's stream ended without a close_notify */
  int identity_required; /* the TLS 1.3 certificate_required alert is present */
  int alert;             /* a fatal alert the peer sent is present */
  unsigned char alert_code; /* the peer alert description when `alert` is set */
  int peer_certificate_missing; /* a server saw the client send no certificate */
  int no_application_protocol;  /* no ALPN protocol was acceptable */
  int callback_failed;          /* a handshake callback refused the ClientHello */
  int certificate_verify_failed; /* the peer certificate failed verification */
  int certificate_error;        /* a certificate parse or encoding error is present */
  int protocol_shutdown;        /* a write reached a shut-down protocol */
} sctls_error_facts;

/* Whether one OpenSSL reason names a protocol-version refusal. The list is the version-related subset OpenSSL
   reports for a record-stream session whose minimum is TLS 1.2 and a handshake session whose minimum is TLS 1.3:
   a peer's alert, a version it cannot accept, or a local check. */
static int sctls_reason_is_version(int reason) {
  switch (reason) {
#ifdef SSL_R_UNSUPPORTED_PROTOCOL
  case SSL_R_UNSUPPORTED_PROTOCOL:
#endif
#ifdef SSL_R_WRONG_VERSION_NUMBER
  case SSL_R_WRONG_VERSION_NUMBER:
#endif
#ifdef SSL_R_VERSION_TOO_LOW
  case SSL_R_VERSION_TOO_LOW:
#endif
#ifdef SSL_R_VERSION_TOO_HIGH
  case SSL_R_VERSION_TOO_HIGH:
#endif
#ifdef SSL_R_NO_PROTOCOLS_AVAILABLE
  case SSL_R_NO_PROTOCOLS_AVAILABLE:
#endif
#ifdef SSL_R_TLSV1_ALERT_PROTOCOL_VERSION
  case SSL_R_TLSV1_ALERT_PROTOCOL_VERSION:
#endif
    return 1;
  default:
    return 0;
  }
}

/* Drain the error queue, recording the facts the classification needs. OpenSSL's queue is per-thread and holds
   only the errors of the failed call, because each entry point clears it first. */
static sctls_error_facts sctls_read_error_facts(void) {
  sctls_error_facts facts = {0};
  facts.empty = 1;
  for (unsigned long error = ERR_get_error(); error != 0; error = ERR_get_error()) {
    int lib = ERR_GET_LIB(error);
    int reason = ERR_GET_REASON(error);
    facts.empty = 0;
    if (sctls_reason_is_version(reason)) {
      facts.version = 1;
    }
#ifdef SSL_AD_REASON_OFFSET
    /* A fatal alert the peer sent is queued as an SSL-library error whose reason is `SSL_AD_REASON_OFFSET`
       plus the alert description; close_notify (description 0) is accepted as the end of the stream instead. */
    if (lib == ERR_LIB_SSL && reason > SSL_AD_REASON_OFFSET
        && reason <= SSL_AD_REASON_OFFSET + 255) {
      facts.alert = 1;
      facts.alert_code = (unsigned char)(reason - SSL_AD_REASON_OFFSET);
    }
#endif
#ifdef SSL_R_UNEXPECTED_EOF_WHILE_READING
    if (reason == SSL_R_UNEXPECTED_EOF_WHILE_READING) {
      facts.unexpected_eof = 1;
    }
#endif
#ifdef SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED
    if (reason == SSL_R_TLSV13_ALERT_CERTIFICATE_REQUIRED) {
      facts.identity_required = 1;
    }
#endif
#ifdef SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE
    if (reason == SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE) {
      facts.peer_certificate_missing = 1;
    }
#endif
#ifdef SSL_R_NO_APPLICATION_PROTOCOL
    if (reason == SSL_R_NO_APPLICATION_PROTOCOL) {
      facts.no_application_protocol = 1;
    }
#endif
#ifdef SSL_R_CALLBACK_FAILED
    if (reason == SSL_R_CALLBACK_FAILED) {
      facts.callback_failed = 1;
    }
#endif
#ifdef SSL_R_CERTIFICATE_VERIFY_FAILED
    if (reason == SSL_R_CERTIFICATE_VERIFY_FAILED) {
      facts.certificate_verify_failed = 1;
    }
#endif
#ifdef SSL_R_PROTOCOL_IS_SHUTDOWN
    if (reason == SSL_R_PROTOCOL_IS_SHUTDOWN) {
      facts.protocol_shutdown = 1;
    }
#endif
    if (lib == ERR_LIB_X509 || lib == ERR_LIB_ASN1) {
      facts.certificate_error = 1;
    }
  }
  return facts;
}

/* Whether the error queue below a failed client-key load says the key was readable but does not match the
   certificate already in the context. OpenSSL's certificate check reports that condition as
   `X509_R_KEY_VALUES_MISMATCH`, and some paths also raise `SSL_R_PRIVATE_KEY_MISMATCH`; either names the key
   check rather than a key-file load failure. The queue is drained, so this is called only after that load has
   already failed. */
static int sctls_key_load_mismatch(void) {
  int mismatch = 0;
  for (unsigned long error = ERR_get_error(); error != 0; error = ERR_get_error()) {
#if defined(X509_R_KEY_VALUES_MISMATCH) || defined(SSL_R_PRIVATE_KEY_MISMATCH)
    int lib = ERR_GET_LIB(error);
    int reason = ERR_GET_REASON(error);
#endif
#ifdef X509_R_KEY_VALUES_MISMATCH
    if (lib == ERR_LIB_X509 && reason == X509_R_KEY_VALUES_MISMATCH) {
      mismatch = 1;
    }
#endif
#ifdef SSL_R_PRIVATE_KEY_MISMATCH
    if (lib == ERR_LIB_SSL && reason == SSL_R_PRIVATE_KEY_MISMATCH) {
      mismatch = 1;
    }
#endif
  }
  return mismatch;
}

/*! ## The ALPN list */

/* Encode the caller's comma-separated protocol list into the wire form the ALPN extension carries: each
   protocol is one length byte followed by its bytes. The list is used verbatim; a token keeps its bytes. An
   empty list configures no extension. `csv_length` is the string's content length, so the conversion never
   depends on a NUL terminator.

   Returns 1 with `*wire_out` owned by the caller, 0 for a list that cannot be encoded (an empty token, a token
   longer than 255 bytes, or a list too long for `SSL_set_alpn_protos`), and -1 when the wire buffer could not
   be allocated. */
static int sctls_alpn_wire(const char *csv, size_t csv_length, unsigned char **wire_out,
                           size_t *length_out) {
  *wire_out = NULL;
  *length_out = 0;
  if (csv_length == 0) {
    return 1;
  }
  /* `SSL_set_alpn_protos` takes the length as an `unsigned int`, and the wire form is at most one byte longer
     than the CSV. */
  if (csv_length >= UINT32_MAX) {
    return 0;
  }
  unsigned char *wire = malloc(csv_length + 1);
  if (wire == NULL) {
    return -1;
  }
  size_t used = 0;
  size_t start = 0;
  for (size_t cursor = 0; cursor <= csv_length; cursor++) {
    if (cursor == csv_length || csv[cursor] == ',') {
      size_t token = cursor - start;
      if (token == 0 || token > 255) {
        free(wire);
        return 0;
      }
      wire[used++] = (unsigned char)token;
      memcpy(wire + used, csv + start, token);
      used += token;
      start = cursor + 1;
    }
  }
  *wire_out = wire;
  *length_out = used;
  return 1;
}

/* Whether `length` bytes are well-formed UTF-8. A selected protocol is reported to Lean as a `String`, so bytes
   that are not valid UTF-8 cannot be represented and are never a usable selection. Overlong forms, surrogates,
   and values above U+10FFFF are rejected. */
static int sctls_utf8_is_valid(const unsigned char *bytes, size_t length) {
  size_t offset = 0;
  while (offset < length) {
    unsigned char first = bytes[offset];
    if (first <= 0x7F) {
      offset += 1;
    } else if (first >= 0xC2 && first <= 0xDF) {
      if (length - offset < 2 || (bytes[offset + 1] & 0xC0) != 0x80) {
        return 0;
      }
      offset += 2;
    } else if (first >= 0xE0 && first <= 0xEF) {
      if (length - offset < 3) {
        return 0;
      }
      unsigned char second = bytes[offset + 1];
      int second_ok = first == 0xE0   ? (second >= 0xA0 && second <= 0xBF)
                      : first == 0xED ? (second >= 0x80 && second <= 0x9F)
                                      : (second & 0xC0) == 0x80;
      if (!second_ok || (bytes[offset + 2] & 0xC0) != 0x80) {
        return 0;
      }
      offset += 3;
    } else if (first >= 0xF0 && first <= 0xF4) {
      if (length - offset < 4) {
        return 0;
      }
      unsigned char second = bytes[offset + 1];
      int second_ok = first == 0xF0   ? (second >= 0x90 && second <= 0xBF)
                      : first == 0xF4 ? (second >= 0x80 && second <= 0x8F)
                                      : (second & 0xC0) == 0x80;
      if (!second_ok || (bytes[offset + 2] & 0xC0) != 0x80 ||
          (bytes[offset + 3] & 0xC0) != 0x80) {
        return 0;
      }
      offset += 4;
    } else {
      return 0;
    }
  }
  return 1;
}

/* Whether `selected` is one protocol of the retained wire offer. The whole nonempty selected byte string must
   equal one complete token of the nonempty offer, and it must be valid UTF-8. The handshake, the accessor, and
   the test wrapper all decide through this one predicate. */
static int sctls_alpn_selection_valid(const unsigned char *offer, size_t offer_length,
                                      const unsigned char *selected, size_t selected_length) {
  if (selected == NULL || selected_length == 0) {
    return 0;
  }
  if (offer == NULL || offer_length == 0) {
    return 0;
  }
  if (!sctls_utf8_is_valid(selected, selected_length)) {
    return 0;
  }
  size_t offset = 0;
  while (offset < offer_length) {
    size_t token_length = offer[offset];
    offset += 1;
    if (token_length == 0 || token_length > offer_length - offset) {
      return 0;
    }
    if (token_length == selected_length &&
        memcmp(offer + offset, selected, selected_length) == 0) {
      return 1;
    }
    offset += token_length;
  }
  return 0;
}

/* Whether `host` is an IP literal. An address is verified as an address and sent without SNI, which RFC 6066
   forbids for bare addresses. */
static int sctls_host_is_address(const char *host) {
  struct in_addr v4;
  struct in6_addr v6;
  return inet_pton(AF_INET, host, &v4) == 1 || inet_pton(AF_INET6, host, &v6) == 1;
}

/* The string inside a `some`, or NULL for `none`; `*length_out` receives its content length. The argument stays
   borrowed. */
static const char *sctls_option_string(b_lean_obj_arg option, size_t *length_out) {
  if (lean_obj_tag(option) == 0) {
    *length_out = 0;
    return NULL;
  }
  lean_object *string = lean_ctor_get(option, 0);
  *length_out = lean_string_size(string) - 1;
  return lean_string_cstr(string);
}

/* Whether the content bytes contain a NUL. `lean_string_size` counts the runtime's trailing NUL, so the content
   length is one less than it reports. A value carrying a NUL between its content bytes cannot reach a C-string
   entry point without being truncated there. */
static int sctls_bytes_have_nul(const char *content, size_t length) {
  return memchr(content, '\0', length) != NULL;
}

/*! ## The platform trust store

OpenSSL's default locations are compiled into the library as `OPENSSLDIR/cert.pem` and `OPENSSLDIR/certs`,
where `OPENSSLDIR` is wherever that OpenSSL was built. An executable that links a relocated OpenSSL therefore
looks for its roots on the build machine: the static OpenSSL a Lean toolchain ships is built under a
`/nix/store` path on Linux and under Homebrew's prefix on macOS, so a binary deployed to a host without that
path trusts nothing. `SSL_CTX_set_default_verify_paths` only installs the lookups: it also reports success when
none of its locations could be loaded, so its result cannot say whether a store was found.

The bridge therefore decides that itself. OpenSSL resolves the file and the directory separately:
`SSL_CERT_FILE` replaces only the compiled-in file and `SSL_CERT_DIR` only the compiled-in directory, and a
process running with elevated privileges ignores both. The file counts as a store when it yielded a
certificate, so a missing, unreadable, or malformed file does not, nor does one holding only revocation lists.
The directory counts when it exists as a directory. OpenSSL reads its entries only while verifying a peer, so an
empty one counts too: without a caller's file that session is created and then refuses every peer as
`untrustedCa`.

When neither trust override is in effect — both `sctls_trust_env` values are null, which includes an elevated
process that ignores them — and the compiled-in file yielded no certificate, the bundles in
`sctls_platform_ca_files` are loaded in order until one yields a certificate, and the compiled-in directory stays
in effect beside it.

Documentation for SSL_CERT_DIR, SSL_CERT_FILE: https://docs.openssl.org/master/man7/openssl-env/#description */

/* The CA bundle locations of the common distributions: Go's `crypto/x509` list for Linux, in its order,
   https://github.com/golang/go/blob/go1.27.3/src/crypto/x509/root_linux.go#L9-L17 (`certFiles`). The
   first that yields a certificate is used. The last entry is also where macOS and OpenBSD keep their system
   bundle. */
static const char *const sctls_platform_ca_files[] = {
    "/etc/ssl/certs/ca-certificates.crt",                /* Debian, Ubuntu, Gentoo, NixOS */
    "/etc/pki/tls/certs/ca-bundle.crt",                  /* Fedora, RHEL 6 */
    "/etc/ssl/ca-bundle.pem",                            /* openSUSE */
    "/etc/pki/tls/cacert.pem",                           /* OpenELEC */
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", /* CentOS, RHEL 7 */
    "/etc/ssl/cert.pem",                                 /* Alpine, macOS, OpenBSD */
};

/* The value of an environment variable OpenSSL reads for its trust locations, or NULL where OpenSSL would
   ignore it because the process runs with elevated privileges. */
static const char *sctls_trust_env(const char *name) {
  return OPENSSL_issetugid() ? NULL : getenv(name);
}

/* Whether the context's store holds a certificate. File locations are read when they are added and directory
   locations only during verification, so before a handshake this reports whether a file yielded
   a certificate. */
static int sctls_store_has_certificate(SSL_CTX *ctx) {
  STACK_OF(X509) *certificates = X509_STORE_get1_all_certs(SSL_CTX_get_cert_store(ctx));
  int found = sk_X509_num(certificates) > 0;
  sk_X509_pop_free(certificates, X509_free);
  return found;
}

/* Whether a directory exists at the path. */
static int sctls_is_directory(const char *path) {
  struct stat probe;
  return stat(path, &probe) == 0 && S_ISDIR(probe.st_mode);
}

/* Whether any entry of a colon-separated directory list, the form `SSL_CERT_DIR` takes, is a directory.
   Returns 1 when one is a directory, 0 when none is, and -1 when an entry cannot be copied because its
   allocation failed; the caller reports that as an allocation refusal rather than as an absent directory. */
static int sctls_dir_list_present(const char *list) {
  const char *start = list;
  for (;;) {
    const char *end = strchr(start, ':');
    size_t length = end == NULL ? strlen(start) : (size_t)(end - start);
    char *entry = malloc(length + 1);
    if (entry == NULL) {
      return -1;
    }
    memcpy(entry, start, length);
    entry[length] = '\0';
    int present = sctls_is_directory(entry);
    free(entry);
    if (present) {
      return 1;
    }
    if (end == NULL) {
      return 0;
    }
    start = end + 1;
  }
}

/* Load the platform roots into `ctx`. Returns 1 when a store is present by the rules above, 0 when the host has
   none, and -1 when the directory probe cannot allocate an entry, so the caller can refuse a session that would
   have nothing to verify against and can report that allocation failure instead of treating it as absence. A 1
   that rests on a directory alone does not promise that the directory holds a certificate. */
static int sctls_load_platform_roots(SSL_CTX *ctx) {
  if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
    return 0;
  }
  const char *env_file = sctls_trust_env(X509_get_default_cert_file_env()); /* SSL_CERT_FILE */
  const char *env_dir = sctls_trust_env(X509_get_default_cert_dir_env());   /* SSL_CERT_DIR */
  int found = sctls_store_has_certificate(ctx);

  if (!found && env_file == NULL && env_dir == NULL) {
    /* We did not find a certificate, and neither trust override is in effect: both effective values are null,
       including when an elevated process makes OpenSSL ignore the variables. So check each of the well-known
       locations as defined in sctls_platform_ca_files.

       (If an override is in effect, we don't want to go guessing other locations!) */
    size_t count = sizeof sctls_platform_ca_files / sizeof sctls_platform_ca_files[0];
    for (size_t i = 0; !found && i < count; i++) {
      /* The load also succeeds for a file holding only revocation lists, so ask the store, not the result. */
      found = SSL_CTX_load_verify_locations(ctx, sctls_platform_ca_files[i], NULL) == 1 &&
              sctls_store_has_certificate(ctx);
    }
  }

  /* Probing leaves errors in OpenSSL's queue for every bundle that did not load. Those are expected, so drop
     them before later code reads the queue to classify a real failure. */
  ERR_clear_error();

  if (found) {
    return 1;
  }
  /* OpenSSL reads a CA directory only during the handshake, so it never shows up in `found`; the most we can
     check here is that the directory OpenSSL will use exists. */
  return sctls_dir_list_present(env_dir != NULL ? env_dir : X509_get_default_cert_dir());
}

/* Load the platform trust store and add the caller's optional certificate-authority file. Returns 1 when the
   store is usable, and 0 with the typed refusal in `*failure_out` otherwise: `allocation` when probing a
   trust-directory entry cannot allocate, `setup` when the platform store has no anchor and no file was supplied
   or the named file does not exist, and `caFile` when a supplied file exists but cannot be read or loaded. This
   is the trust policy shared by the record-stream, handshake, and server sessions. */
static int sctls_load_trust_store(SSL_CTX *ctx, const char *ca_file, unsigned *failure_out) {
  /* The platform roots are the default anchor, including the distribution-bundle fallback above. A caller's file
     is added to that store, so it extends the platform roots and is the only anchor when the host has none; with
     neither, the session has nothing to verify against and is refused before the handshake instead of failing
     every peer as `untrustedCa`. */
  int defaults_loaded = sctls_load_platform_roots(ctx);
  if (defaults_loaded < 0) {
    *failure_out = SCTLS_ERROR_ALLOCATION;
    return 0;
  }
  if (ca_file != NULL) {
    /* Whether a file exists at the named path is a configuration question, while whether a file that does exist
       can be read is a trust-store question. Probing the path keeps those classifications apart: a path with no
       file is refused as `setup`, and only a file that is present is offered to OpenSSL, whose own refusal then
       reports `caFile`. A probe that fails for any reason other than absence found something at the path that
       cannot be reached, which is likewise `caFile`. */
    struct stat probe;
    if (stat(ca_file, &probe) != 0) {
      *failure_out = (errno == ENOENT || errno == ENOTDIR) ? SCTLS_ERROR_SETUP
                                                           : SCTLS_ERROR_CA_FILE;
      return 0;
    }
    if (SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1) {
      *failure_out = SCTLS_ERROR_CA_FILE;
      return 0;
    }
  } else if (!defaults_loaded) {
    *failure_out = SCTLS_ERROR_SETUP;
    return 0;
  }
  return 1;
}

/* Load the platform trust store, add the caller's certificate-authority file, and load and check the optional
   identity pair (the client pair for record-stream and client-role handshake sessions, the server pair for a
   handshake server). Returns 1 when the context is ready, and 0 with the typed refusal in `*failure_out`
   otherwise. The exact classification and ordering are shared by the record-stream and handshake sessions. */
static int sctls_load_credentials(SSL_CTX *ctx, const char *ca_file, const char *cert_file,
                                  const char *key_file, unsigned *failure_out) {
  if (!sctls_load_trust_store(ctx, ca_file, failure_out)) {
    return 0;
  }

  /* The identity pair is loaded and checked here, before the session object exists, so a certificate it cannot
     present is refused before any handshake byte. The context owns the parsed certificate and key; the single
     cleanup path below releases them along with the context on every refusal. */
  if (cert_file != NULL) {
    if (SSL_CTX_use_certificate_chain_file(ctx, cert_file) != 1) {
      *failure_out = SCTLS_ERROR_CLIENT_CERTIFICATE;
      return 0;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) != 1) {
      /* The certificate is already loaded, so OpenSSL's own load path checks the key against it and reports a
         key that parses but does not match as the key-check refusal. Any other failure is the key file. */
      *failure_out = sctls_key_load_mismatch() ? SCTLS_ERROR_CLIENT_KEY_CHECK
                                               : SCTLS_ERROR_CLIENT_KEY;
      return 0;
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
      *failure_out = SCTLS_ERROR_CLIENT_KEY_CHECK;
      return 0;
    }
  }
  return 1;
}

/* Configure the verified host name, SNI for a DNS name, and ALPN wire offer on `ssl`. Returns 1 on success and 0
   when OpenSSL refuses the configuration, which the caller reports as `setup`. */
static int sctls_configure_host_alpn(SSL *ssl, const char *host, size_t host_length,
                                     const unsigned char *alpn_wire, size_t alpn_length) {
  X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
  X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
  if (sctls_host_is_address(host)) {
    if (X509_VERIFY_PARAM_set1_ip_asc(param, host) != 1) {
      return 0;
    }
  } else {
    if (X509_VERIFY_PARAM_set1_host(param, host, host_length) != 1) {
      return 0;
    }
    if (SSL_set_tlsext_host_name(ssl, host) != 1) {
      return 0;
    }
  }
  if (alpn_wire != NULL && SSL_set_alpn_protos(ssl, alpn_wire, (unsigned int)alpn_length) != 0) {
    return 0;
  }
  return 1;
}

/*! ## Open one session

The platform trust store is loaded first and the caller's certificate-authority file is added to it, so a private
authority extends the platform roots rather than replacing them. A supplied path where no file exists names no
anchor and is refused as `setup`; a supplied file that exists but cannot be read is refused as `caFile`, and so is
one that exists and is readable but cannot be loaded. Both refusals happen before any handshake byte is produced.
A host whose platform store cannot be loaded and which supplies no file has no anchor at all and is refused as
`setup`. A NUL between the content bytes of the host, the optional CA path, the optional client certificate or
key path, or the ALPN list cannot be represented by the C-string entry points that consume them, so all are
refused as `setup` before those calls; an empty host is refused the same way because it would configure no
identity to check. Supplying exactly one of the client certificate and key paths is likewise `setup`; when both
are supplied the certificate and key are loaded into the context and checked against each other before any
handshake byte, refused as `clientCertificate`, `clientKey`, or `clientKeyCheck` at the step that failed. When
the caller enables post-handshake authentication, the extension is enabled on the session object before it is
returned, so the ClientHello advertises it. Returns the handle, or the typed refusal, and releases everything it
allocated on the way out. */
LEAN_EXPORT lean_object *sctls_new(b_lean_obj_arg host_obj, b_lean_obj_arg ca_obj,
                                   b_lean_obj_arg cert_obj, b_lean_obj_arg key_obj,
                                   b_lean_obj_arg alpn_obj, uint8_t post_handshake_auth) {
  size_t host_length = lean_string_size(host_obj) - 1;
  const char *host = lean_string_cstr(host_obj);
  size_t ca_length = 0;
  const char *ca_file = sctls_option_string(ca_obj, &ca_length);
  size_t cert_length = 0;
  const char *cert_file = sctls_option_string(cert_obj, &cert_length);
  size_t key_length = 0;
  const char *key_file = sctls_option_string(key_obj, &key_length);
  size_t alpn_csv_length = lean_string_size(alpn_obj) - 1;
  const char *alpn_csv = lean_string_cstr(alpn_obj);

  unsigned char *alpn_wire = NULL;
  size_t alpn_length = 0;
  SSL_CTX *ctx = NULL;
  SSL *ssl = NULL;
  sctls_session *session = NULL;
  char *remembered = NULL;
  unsigned failure = SCTLS_ERROR_ALLOCATION;

  ERR_clear_error();

  /* A NUL between the content bytes cannot be passed to a C-string entry point without truncating the value, and
     an empty name would configure no identity to check. Both are configuration errors rather than a peer
     refusal, and both are decided before any C-string call sees the input. */
  if (host_length == 0 || sctls_bytes_have_nul(host, host_length) ||
      (ca_file != NULL && sctls_bytes_have_nul(ca_file, ca_length)) ||
      (cert_file != NULL && sctls_bytes_have_nul(cert_file, cert_length)) ||
      (key_file != NULL && sctls_bytes_have_nul(key_file, key_length)) ||
      sctls_bytes_have_nul(alpn_csv, alpn_csv_length)) {
    failure = SCTLS_ERROR_SETUP;
    goto fail;
  }
  /* The identity is one pair: a session either presents both a certificate and its key or neither. */
  if ((cert_file == NULL) != (key_file == NULL)) {
    failure = SCTLS_ERROR_SETUP;
    goto fail;
  }
  switch (sctls_alpn_wire(alpn_csv, alpn_csv_length, &alpn_wire, &alpn_length)) {
  case 1:
    break;
  case 0:
    failure = SCTLS_ERROR_SETUP;
    goto fail;
  default:
    failure = SCTLS_ERROR_ALLOCATION;
    goto fail;
  }

  ctx = SSL_CTX_new(TLS_client_method());
  if (ctx == NULL) {
    failure = SCTLS_ERROR_ALLOCATION;
    goto fail;
  }
  if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
    failure = SCTLS_ERROR_SETUP;
    goto fail;
  }
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
  /* Renegotiation would make one direction need to write while the caller drives the other, which this bridge
     cannot carry; no supported use needs it. */
  SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);
  SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

  if (!sctls_load_credentials(ctx, ca_file, cert_file, key_file, &failure)) {
    goto fail;
  }

  ssl = SSL_new(ctx);
  if (ssl == NULL) {
    failure = SCTLS_ERROR_ALLOCATION;
    goto fail;
  }

  BIO *read_bio = BIO_new(BIO_s_mem());
  BIO *write_bio = BIO_new(BIO_s_mem());
  if (read_bio == NULL || write_bio == NULL) {
    BIO_free(read_bio);
    BIO_free(write_bio);
    failure = SCTLS_ERROR_ALLOCATION;
    goto fail;
  }
  /* An empty memory BIO must ask for a retry rather than report end-of-stream: the handshake's first step and
     every idle read begin with no input buffered, and end-of-stream is signalled by the transport through
     `sctls_input_eof`. */
  BIO_set_mem_eof_return(read_bio, -1);
  /* `SSL_set_bio` takes ownership of both buffers; the failure below releases them through the session. */
  SSL_set_bio(ssl, read_bio, write_bio);
  SSL_set_connect_state(ssl);
  /* Whether the ClientHello advertises the TLS 1.3 `post_handshake_auth` extension is decided before the first
     handshake byte, so an enabled session asks for it here. `SSL_set_post_handshake_auth` returns void. */
  if (post_handshake_auth != 0) {
    SSL_set_post_handshake_auth(ssl, 1);
  }

  if (!sctls_configure_host_alpn(ssl, host, host_length, alpn_wire, alpn_length)) {
    failure = SCTLS_ERROR_SETUP;
    goto fail;
  }

  session = malloc(sizeof *session);
  remembered = malloc(host_length + 1);
  if (session == NULL || remembered == NULL) {
    failure = SCTLS_ERROR_ALLOCATION;
    goto fail;
  }
  memcpy(remembered, host, host_length + 1);

  session->ctx = ctx;
  session->ssl = ssl;
  session->host = remembered;
  session->alpn_offer = alpn_wire;
  session->alpn_offer_length = alpn_length;
  session->complete = 0;
  session->failure_recorded = 0;
  session->failure_tag = SCTLS_ERROR_RECORD;
  session->failure_alert = 0;
  /* The session owns the wire offer from here on; `sctls_free` is the only other place that releases it. */
  alpn_wire = NULL;
  return sctls_io_ok(sctls_mk_except_ok(lean_box_usize((size_t)session)));

fail:
  free(alpn_wire);
  free(remembered);
  free(session);
  if (ssl != NULL) {
    /* Frees the two memory BIOs it owns as well. */
    SSL_free(ssl);
  }
  if (ctx != NULL) {
    SSL_CTX_free(ctx);
  }
  return sctls_io_error(failure);
}

/*! ## Advance the handshake

`complete` means this client's side of the handshake finished and the configured peer verification passed:
the peer's chain and name were checked locally. It does not mean the peer accepted the client's identity, and
a strict TLS 1.3 peer may still send `certificate_required` after the client's Finished. `wantInput` and
`wantOutput` mean the caller must feed ciphertext or send what `sctls_take_output` reports. A refusal is the
typed check that refused the peer.

A name mismatch and a protocol-version refusal are known only once the peer has answered, so they are reported
here rather than at setup. A chain that did not verify other than by name is reported as `untrustedCa`. A
transport that ends before the handshake completes is reported as `truncated`. A peer that selected an ALPN
protocol this session did not offer, or bytes that are not valid UTF-8, is refused as `handshake` rather than
reported complete. */
LEAN_EXPORT lean_object *sctls_handshake(size_t handle) {
  sctls_session *session = (sctls_session *)handle;
  if (session->complete) {
    return sctls_io_ok(sctls_mk_except_ok(sctls_box_enum(SCTLS_HANDSHAKE_COMPLETE)));
  }
  ERR_clear_error();

  int result = SSL_do_handshake(session->ssl);
  if (result == 1) {
    /* A server that selects nothing is valid and leaves the accessor reporting none; any nonempty selection must
       be one whole protocol the session offered. Completion is recorded only after that check passes. */
    const unsigned char *selected = NULL;
    unsigned int selected_length = 0;
    SSL_get0_alpn_selected(session->ssl, &selected, &selected_length);
    if (selected_length > 0 &&
        !sctls_alpn_selection_valid(session->alpn_offer, session->alpn_offer_length, selected,
                                    (size_t)selected_length)) {
      return sctls_io_error(SCTLS_ERROR_HANDSHAKE);
    }
    session->complete = 1;
    return sctls_io_ok(sctls_mk_except_ok(sctls_box_enum(SCTLS_HANDSHAKE_COMPLETE)));
  }
  int error = SSL_get_error(session->ssl, result);
  if (error == SSL_ERROR_WANT_READ) {
    return sctls_io_ok(sctls_mk_except_ok(sctls_box_enum(SCTLS_HANDSHAKE_WANT_INPUT)));
  }
  if (error == SSL_ERROR_WANT_WRITE) {
    return sctls_io_ok(sctls_mk_except_ok(sctls_box_enum(SCTLS_HANDSHAKE_WANT_OUTPUT)));
  }

  /* The verification result names the check that refused the peer's identity. It is consulted before the
     error queue so a peer whose chain or name failed is reported as that refusal even if it then hung up. */
  long verify = SSL_get_verify_result(session->ssl);
  if (verify != X509_V_OK) {
    ERR_clear_error();
    if (verify == X509_V_ERR_HOSTNAME_MISMATCH || verify == X509_V_ERR_IP_ADDRESS_MISMATCH) {
      return sctls_io_error(SCTLS_ERROR_HOSTNAME_MISMATCH);
    }
    return sctls_io_error(SCTLS_ERROR_UNTRUSTED_CA);
  }

  sctls_error_facts facts = sctls_read_error_facts();
  if (facts.version) {
    return sctls_io_error(SCTLS_ERROR_PROTOCOL_VERSION);
  }
  if (facts.unexpected_eof || (error == SSL_ERROR_SYSCALL && facts.empty)) {
    return sctls_io_error(SCTLS_ERROR_TRUNCATED);
  }
  return sctls_io_error(SCTLS_ERROR_HANDSHAKE);
}

/*! ## Hand received ciphertext to the session */

LEAN_EXPORT lean_object *sctls_feed(size_t handle, b_lean_obj_arg bytes) {
  sctls_session *session = (sctls_session *)handle;
  size_t length = lean_sarray_size(bytes);
  const unsigned char *data = lean_sarray_cptr(bytes);
  size_t offset = 0;
  BIO *read_bio = SSL_get_rbio(session->ssl);
  ERR_clear_error();
  while (offset < length) {
    size_t chunk = length - offset;
    if (chunk > SCTLS_IO_LIMIT) {
      chunk = SCTLS_IO_LIMIT;
    }
    int count = BIO_write(read_bio, data + offset, (int)chunk);
    if (count <= 0) {
      /* A memory BIO accepts every byte it is handed or fails to grow, which is an allocation failure, not a
         peer refusal. */
      ERR_clear_error();
      return sctls_io_error(SCTLS_ERROR_ALLOCATION);
    }
    offset += (size_t)count;
  }
  return sctls_io_ok(sctls_mk_except_ok(lean_box(0)));
}

/*! ## Report that the transport has ended

Called once, after every received byte has been handed to `sctls_feed`. Setting the read BIO's end-of-stream
return to 0 makes the next `sctls_read` observe the end: it then reports the peer's close_notify as a clean end,
or refuses a stream that ended without one. Leaving the retry sentinel in place would make an ended transport
look like an idle one forever. */
LEAN_EXPORT lean_object *sctls_input_eof(size_t handle) {
  sctls_session *session = (sctls_session *)handle;
  BIO *read_bio = SSL_get_rbio(session->ssl);
  if (read_bio != NULL) {
    BIO_set_mem_eof_return(read_bio, 0);
  }
  return sctls_io_unit();
}

/*! ## Ciphertext the session wants sent, in order */

LEAN_EXPORT lean_object *sctls_take_output(size_t handle) {
  sctls_session *session = (sctls_session *)handle;
  BIO *write_bio = SSL_get_wbio(session->ssl);
  size_t pending = (size_t)BIO_ctrl_pending(write_bio);
  lean_object *array = lean_alloc_sarray(1, pending, pending);
  size_t written = 0;
  while (written < pending) {
    size_t chunk = pending - written;
    if (chunk > SCTLS_IO_LIMIT) {
      chunk = SCTLS_IO_LIMIT;
    }
    int count = BIO_read(write_bio, lean_sarray_cptr(array) + written, (int)chunk);
    if (count <= 0) {
      break;
    }
    written += (size_t)count;
  }
  if (written == pending) {
    return sctls_io_ok(array);
  }
  /* A short read leaves the tail of the allocation uninitialised; hand back an exactly sized copy instead. */
  lean_object *trimmed = sctls_mk_byte_array(lean_sarray_cptr(array), written);
  lean_dec(array);
  return sctls_io_ok(trimmed);
}

/*! ## Read plaintext without blocking

`data` carries the bytes, `eof` means the peer's close_notify was received, and `wantRead`/`wantWrite` mean the
caller must feed ciphertext or send output. A size of zero is a no-op that reports `wantRead`. A stream that
ended without the peer's close_notify is refused as `truncated`; nothing else that reads as end-of-stream is
accepted as a clean end. A peer that required a client identity is refused as `clientIdentityRequired` only for
the TLS 1.3 certificate_required alert (reason 1116); the TLS 1.2 alert is not this constructor. */
LEAN_EXPORT lean_object *sctls_read(size_t handle, size_t size) {
  sctls_session *session = (sctls_session *)handle;
  if (size == 0) {
    return sctls_io_ok(sctls_mk_except_ok(sctls_mk_ctor(SCTLS_READ_WANT_READ)));
  }
  if (size > SCTLS_IO_LIMIT) {
    size = SCTLS_IO_LIMIT;
  }
  /* A terminal break `sctls_failure` classified is replayed, so a later `read` answers the same way whether or
     not `failure?` looked first. For an alert its record was consumed by the peek, and `SSL_read` would
     otherwise see only the received shutdown and report a clean end. The peek recorded only when it found no
     plaintext, so replaying never hides a readable byte. */
  if (session->failure_recorded) {
    return sctls_io_error(session->failure_tag);
  }
  unsigned char *buffer = malloc(size);
  if (buffer == NULL) {
    return sctls_io_error(SCTLS_ERROR_ALLOCATION);
  }
  ERR_clear_error();
  int count = SSL_read(session->ssl, buffer, (int)size);
  if (count > 0) {
    lean_object *bytes = sctls_mk_byte_array(buffer, (size_t)count);
    free(buffer);
    return sctls_io_ok(sctls_mk_except_ok(sctls_mk_read_data(bytes)));
  }
  free(buffer);

  int error = SSL_get_error(session->ssl, count);
  if (error == SSL_ERROR_WANT_READ) {
    return sctls_io_ok(sctls_mk_except_ok(sctls_mk_ctor(SCTLS_READ_WANT_READ)));
  }
  if (error == SSL_ERROR_WANT_WRITE) {
    return sctls_io_ok(sctls_mk_except_ok(sctls_mk_ctor(SCTLS_READ_WANT_WRITE)));
  }

  /* An end is accepted only when the peer proved it with a close_notify, which OpenSSL records as a received
     shutdown. Anything else that reads as end-of-stream is a transport that stopped mid-stream. */
  int received_shutdown = (SSL_get_shutdown(session->ssl) & SSL_RECEIVED_SHUTDOWN) != 0;
  sctls_error_facts facts = sctls_read_error_facts();
  if (received_shutdown && (error == SSL_ERROR_ZERO_RETURN || error == SSL_ERROR_SYSCALL)) {
    return sctls_io_ok(sctls_mk_except_ok(sctls_mk_ctor(SCTLS_READ_EOF)));
  }
  if (facts.unexpected_eof || (error == SSL_ERROR_SYSCALL && facts.empty)) {
    return sctls_io_error(SCTLS_ERROR_TRUNCATED);
  }
  /* Only the TLS 1.3 certificate_required alert names a missing client identity. The TLS 1.2 alert has no
     dedicated reason: it refuses the handshake and is reported as `handshake`, never as this constructor. */
  if (facts.identity_required) {
    return sctls_io_error(SCTLS_ERROR_CLIENT_IDENTITY_REQUIRED);
  }
  return sctls_io_error(SCTLS_ERROR_RECORD);
}

/* Classify what a peek observed. `alert_out` distinguishes the fatal alert the peer sent, which is the only
   classification `failure?` reports; a terminal record failure and an unexpected end are still recorded so
   `read` reports `record` or `truncated` rather than a clean end. An orderly close is left to `read` as `eof`,
   so it is not recorded at all. */
static int sctls_failure_tag(sctls_session *session, int error, sctls_error_facts facts,
                             unsigned *tag_out, int *alert_out) {
  int received_shutdown = (SSL_get_shutdown(session->ssl) & SSL_RECEIVED_SHUTDOWN) != 0;
  if (facts.alert) {
    *tag_out = facts.identity_required ? SCTLS_ERROR_CLIENT_IDENTITY_REQUIRED : SCTLS_ERROR_RECORD;
    *alert_out = 1;
    return 1;
  }
  *alert_out = 0;
  if (received_shutdown && (error == SSL_ERROR_ZERO_RETURN || error == SSL_ERROR_SYSCALL)) {
    return 0;
  }
  if (facts.unexpected_eof || (error == SSL_ERROR_SYSCALL && facts.empty)) {
    *tag_out = SCTLS_ERROR_TRUNCATED;
    return 1;
  }
  *tag_out = SCTLS_ERROR_RECORD;
  return 1;
}

/*! ## Observe a terminal TLS refusal without consuming input

`some error` means the peer sent a fatal alert, and carries the `Error` the read path assigns to it. `none`
means the session has no fatal alert to report: the peek found buffered plaintext, the session is idle and
wants more input, the transport closed in an orderly way, or the peek reached a terminal record failure or an
unexpected end, which are failures of the stream rather than a refusal the peer stated.

The peek is non-consuming: plaintext it finds stays readable. A terminal break the peek reaches is recorded and
`sctls_read` replays its classification, so `read` answers the same way whether or not `failure?` looked first;
for an alert, whose record the peek consumes, the replay is also what prevents a later `read` from reporting a
clean end. Once recorded, `read` returns the same `Error` on every later call; only a fatal alert is also
returned by this call. */
LEAN_EXPORT lean_object *sctls_failure(size_t handle) {
  sctls_session *session = (sctls_session *)handle;
  if (session->failure_recorded) {
    if (session->failure_alert) {
      return sctls_io_ok(sctls_mk_option_error(session->failure_tag));
    }
    return sctls_io_ok(sctls_mk_option_none());
  }
  ERR_clear_error();
  unsigned char byte = 0;
  int count = SSL_peek(session->ssl, &byte, 1);
  if (count > 0) {
    ERR_clear_error();
    return sctls_io_ok(sctls_mk_option_none());
  }
  int error = SSL_get_error(session->ssl, count);
  if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
    ERR_clear_error();
    return sctls_io_ok(sctls_mk_option_none());
  }
  unsigned tag = SCTLS_ERROR_RECORD;
  int alert = 0;
  if (!sctls_failure_tag(session, error, sctls_read_error_facts(), &tag, &alert)) {
    return sctls_io_ok(sctls_mk_option_none());
  }
  session->failure_recorded = 1;
  session->failure_tag = tag;
  session->failure_alert = alert;
  if (alert) {
    return sctls_io_ok(sctls_mk_option_error(tag));
  }
  return sctls_io_ok(sctls_mk_option_none());
}

/*! ## Encrypt from an offset

The count of accepted bytes is reported; a count shorter than the offered bytes means the caller advances by it
and retries. `wantRead`/`wantWrite` mean the session cannot accept bytes until the caller feeds ciphertext or
sends output.

A write never waits for the transport: the write BIO is in memory and grows as needed, so an accepted count says
the plaintext was encrypted, not that the peer received it. OpenSSL's contract is that a call which returned a
want is repeated with the same arguments and the same offset; abandoning it and starting another operation is
outside that contract, and the shutdown that follows reports whether it actually queued an alert. */
LEAN_EXPORT lean_object *sctls_write(size_t handle, b_lean_obj_arg bytes, size_t offset) {
  sctls_session *session = (sctls_session *)handle;
  size_t length = lean_sarray_size(bytes);
  if (offset >= length) {
    return sctls_io_ok(sctls_mk_except_ok(sctls_mk_write_written(0)));
  }
  size_t remaining = length - offset;
  if (remaining > SCTLS_IO_LIMIT) {
    remaining = SCTLS_IO_LIMIT;
  }
  ERR_clear_error();
  int count = SSL_write(session->ssl, (const void *)(lean_sarray_cptr(bytes) + offset), (int)remaining);
  if (count > 0) {
    return sctls_io_ok(sctls_mk_except_ok(sctls_mk_write_written((size_t)count)));
  }
  int error = SSL_get_error(session->ssl, count);
  if (error == SSL_ERROR_WANT_READ) {
    return sctls_io_ok(sctls_mk_except_ok(sctls_mk_ctor(SCTLS_WRITE_WANT_READ)));
  }
  if (error == SSL_ERROR_WANT_WRITE) {
    return sctls_io_ok(sctls_mk_except_ok(sctls_mk_ctor(SCTLS_WRITE_WANT_WRITE)));
  }
  return sctls_io_error(SCTLS_ERROR_RECORD);
}

/*! ## Start the shutdown

Reports what OpenSSL actually did. `queued` means this side's close_notify is in the write BIO and is taken with
`sctls_take_output`. A want means no close_notify was queued by this call; the same call may be retried once the
direction moves, and the caller must not drain the alert that is not there. `refused` means the session produced
no close_notify: the handshake has not completed, or the protocol state is in the middle of another operation, and
the caller must report an abrupt end. A result of 0 or 1 from `SSL_shutdown` is the only proof the alert was
queued, so a want is never folded into success. */
LEAN_EXPORT lean_object *sctls_shutdown(size_t handle) {
  sctls_session *session = (sctls_session *)handle;
  ERR_clear_error();
  int result = SSL_shutdown(session->ssl);
  if (result >= 0) {
    ERR_clear_error();
    return sctls_io_ok(sctls_box_enum(SCTLS_SHUTDOWN_QUEUED));
  }
  int error = SSL_get_error(session->ssl, result);
  if (error == SSL_ERROR_WANT_READ) {
    ERR_clear_error();
    return sctls_io_ok(sctls_box_enum(SCTLS_SHUTDOWN_WANT_READ));
  }
  if (error == SSL_ERROR_WANT_WRITE) {
    ERR_clear_error();
    return sctls_io_ok(sctls_box_enum(SCTLS_SHUTDOWN_WANT_WRITE));
  }
  ERR_clear_error();
  return sctls_io_ok(sctls_box_enum(SCTLS_SHUTDOWN_REFUSED));
}

/*! ## Report the negotiated protocol

The protocol is the one OpenSSL recorded in the session's negotiated field, and only a selection the handshake
predicate accepts is reported. `none` means the peer selected nothing: it answered the handshake without an ALPN
selection, or with the extension absent. A `String` is built only after the bytes passed UTF-8 validation, with
the runtime's safe constructor. */
LEAN_EXPORT lean_object *sctls_alpn_selected(size_t handle) {
  sctls_session *session = (sctls_session *)handle;
  const unsigned char *protocol = NULL;
  unsigned int length = 0;
  SSL_get0_alpn_selected(session->ssl, &protocol, &length);
  if (length == 0) {
    return sctls_io_ok(sctls_mk_ctor(0));
  }
  if (!sctls_alpn_selection_valid(session->alpn_offer, session->alpn_offer_length, protocol,
                                  (size_t)length)) {
    return sctls_io_ok(sctls_mk_ctor(0));
  }
  lean_object *some = lean_alloc_ctor(1, 1, 0);
  lean_ctor_set(some, 0, lean_mk_string_from_bytes((const char *)protocol, (size_t)length));
  return sctls_io_ok(some);
}

/*! ## Decide a protocol selection (test probe)

The Lean contract suite calls this to exercise the same membership decision the handshake and the accessor
apply, without a peer. `offered_wire` is the length-prefixed offer a session would send and `selected` is the
peer's raw selection; the result is `.ok ()` exactly when the handshake would accept that selection and
`.error .handshake` otherwise. Both arguments are borrowed. */
LEAN_EXPORT lean_object *sctls_validate_selected(b_lean_obj_arg offered_wire, b_lean_obj_arg selected) {
  const unsigned char *offer = lean_sarray_cptr(offered_wire);
  size_t offer_length = lean_sarray_size(offered_wire);
  const unsigned char *chosen = lean_sarray_cptr(selected);
  size_t chosen_length = lean_sarray_size(selected);
  if (sctls_alpn_selection_valid(offer, offer_length, chosen, chosen_length)) {
    return sctls_mk_except_ok(lean_box(0));
  }
  return sctls_mk_except_error(SCTLS_ERROR_HANDSHAKE);
}

/*! ## Release the session

Frees the session object (which owns both memory BIOs), its context, the remembered name, and the retained ALPN
offer. This is the only place a record-stream session is released. */
LEAN_EXPORT lean_object *sctls_free(size_t handle) {
  sctls_session *session = (sctls_session *)handle;
  if (session != NULL) {
    if (session->ssl != NULL) {
      SSL_free(session->ssl);
    }
    if (session->ctx != NULL) {
      SSL_CTX_free(session->ctx);
    }
    free(session->host);
    free(session->alpn_offer);
    free(session);
  }
  return sctls_io_unit();
}

/*! ## Record-free TLS 1.3 handshake sessions

One handshake session is one OpenSSL SSL object configured with `SSL_set_quic_tls_cbs`; the record layer is
replaced by callbacks that append outbound handshake message chunks, per-direction traffic secrets, and the
authenticated completion record to the native event queue, and that take inbound handshake message bytes from
per-phase queues. The callbacks never call into Lean. `drain` copies the queued events into Lean values and
clears the queue; `abort` clears the queues and marks the session terminal; `free` is the sole native release.

OpenSSL's QUIC-TLS callbacks carry no phase parameter on their send/receive entry points: the protection level
is established by `yield_secret` (read or write direction), which is tracked as the current TLS phase for
tagging outbound chunks and selecting the inbound queue. The callback's protection-level values correspond to
the public TLS phases; no OpenSSL or transport-level vocabulary reaches the public Lean surface. Peer extension
0x39 data comes from `got_transport_params`, which is invoked only when the peer actually sent the extension,
so absence and present-but-empty remain distinct. Alerts are delivered only to the alert callback and never
enter the outbound handshake queue. */

typedef struct sctls_hs_buf {
  unsigned char *data;
  size_t len;
  struct sctls_hs_buf *next;
} sctls_hs_buf;

typedef struct sctls_hs_event {
  unsigned char kind;
  unsigned char phase;
  unsigned char direction;
  unsigned char suite;
  unsigned char *data;
  size_t len;
  int ext_present;
  unsigned char *ext_data;
  size_t ext_len;
  struct sctls_hs_event *next;
} sctls_hs_event;

typedef struct {
  unsigned char header[4];
  size_t header_have;
  uint32_t body_remaining;
  int key_update_pending;
} sctls_hs_framer;

typedef struct {
  SSL_CTX *ctx;
  SSL *ssl;
  char *host;
  unsigned char *alpn_offer;
  size_t alpn_offer_length;
  unsigned char *local_ext;
  size_t local_ext_len;
  unsigned char role;
  int complete;
  int aborted;
  int failed;
  int key_update_terminal;
  int internal_error;
  int alert_seen;
  unsigned char last_alert;
  unsigned char write_phase;
  unsigned char read_phase;
  int peer_ext_present;
  unsigned char *peer_ext_data;
  size_t peer_ext_len;
  sctls_hs_buf *in_head[4];
  sctls_hs_buf *in_tail[4];
  int provided_phase;
  sctls_hs_framer frame[4];
  sctls_hs_event *ev_head;
  sctls_hs_event *ev_tail;
} sctls_hs_session;

/* `Tls.Handshake.Error.refused (error : Tls.Error) (alert : Option UInt8)`: Lean stores the alert object as
   field 0 and the `Tls.Error` enumeration tag as a scalar uint8 at offset `sizeof(void*)`. */
static lean_object *sctls_hs_mk_error_refused(unsigned tls_tag, int alert_seen, unsigned char alert) {
  lean_object *option;
  if (alert_seen) {
    option = lean_alloc_ctor(1, 1, 0);
    lean_ctor_set(option, 0, lean_box((size_t)alert));
  } else {
    option = lean_box(0);
  }
  lean_object *error = lean_alloc_ctor(SCTLS_HS_ERROR_REFUSED, 1, 1);
  lean_ctor_set(error, 0, option);
  lean_ctor_set_uint8(error, sizeof(void*) * 1, (uint8_t)tls_tag);
  return error;
}

/* `Tls.Handshake.Error.keyUpdate`, the nullary scalar constructor. */
static lean_object *sctls_hs_mk_error_key_update(void) {
  return lean_box(SCTLS_HS_ERROR_KEY_UPDATE);
}

/* `Tls.Handshake.Error.peerCertificateRequired (alert : Option UInt8)`. */
static lean_object *sctls_hs_mk_error_peer_required(int alert_seen, unsigned char alert) {
  lean_object *option;
  if (alert_seen) {
    option = lean_alloc_ctor(1, 1, 0);
    lean_ctor_set(option, 0, lean_box((size_t)alert));
  } else {
    option = lean_box(0);
  }
  lean_object *error = lean_alloc_ctor(SCTLS_HS_ERROR_PEER_CERTIFICATE_REQUIRED, 1, 0);
  lean_ctor_set(error, 0, option);
  return error;
}

static lean_object *sctls_hs_except_error(lean_object *error) {
  lean_object *result = lean_alloc_ctor(0, 1, 0);
  lean_ctor_set(result, 0, error);
  return result;
}

static lean_object *sctls_hs_io_refused(unsigned tls_tag, int alert_seen, unsigned char alert) {
  return lean_io_result_mk_ok(
      sctls_hs_except_error(sctls_hs_mk_error_refused(tls_tag, alert_seen, alert)));
}

static lean_object *sctls_hs_refusal(sctls_hs_session *session, unsigned tls_tag) {
  return sctls_hs_io_refused(tls_tag, session->alert_seen, session->last_alert);
}

static lean_object *sctls_hs_io_key_update(void) {
  return lean_io_result_mk_ok(sctls_hs_except_error(sctls_hs_mk_error_key_update()));
}

/* A nullary `Tls.Handshake.Error` constructor returned directly as `.error`. */
static lean_object *sctls_hs_io_direct_error(unsigned error_tag) {
  return lean_io_result_mk_ok(sctls_hs_except_error(lean_box(error_tag)));
}

static lean_object *sctls_hs_io_peer_required(sctls_hs_session *session) {
  return lean_io_result_mk_ok(sctls_hs_except_error(
      sctls_hs_mk_error_peer_required(session->alert_seen, session->last_alert)));
}

static lean_object *sctls_hs_io_ok_unit(void) {
  return lean_io_result_mk_ok(sctls_mk_except_ok(lean_box(0)));
}

static void sctls_hs_clear_events(sctls_hs_session *session) {
  sctls_hs_event *event = session->ev_head;
  while (event != NULL) {
    sctls_hs_event *next = event->next;
    free(event->data);
    free(event->ext_data);
    free(event);
    event = next;
  }
  session->ev_head = NULL;
  session->ev_tail = NULL;
}

static void sctls_hs_clear_inputs(sctls_hs_session *session) {
  for (int phase = 0; phase < 4; phase++) {
    sctls_hs_buf *buffer = session->in_head[phase];
    while (buffer != NULL) {
      sctls_hs_buf *next = buffer->next;
      free(buffer->data);
      free(buffer);
      buffer = next;
    }
    session->in_head[phase] = NULL;
    session->in_tail[phase] = NULL;
  }
  session->provided_phase = -1;
}

static int sctls_hs_event_append(sctls_hs_session *session, sctls_hs_event *event) {
  event->next = NULL;
  if (session->ev_tail != NULL) {
    session->ev_tail->next = event;
  } else {
    session->ev_head = event;
  }
  session->ev_tail = event;
  return 1;
}

static int sctls_hs_push_output(sctls_hs_session *session, unsigned char phase,
                                const unsigned char *data, size_t len) {
  sctls_hs_event *event = calloc(1, sizeof *event);
  if (event == NULL) {
    return 0;
  }
  unsigned char *copy = malloc(len > 0 ? len : 1);
  if (copy == NULL) {
    free(event);
    return 0;
  }
  if (len > 0) {
    memcpy(copy, data, len);
  }
  event->kind = SCTLS_HS_EVENT_OUTPUT;
  event->phase = phase;
  event->data = copy;
  event->len = len;
  return sctls_hs_event_append(session, event);
}

static int sctls_hs_push_secret(sctls_hs_session *session, unsigned char phase,
                                unsigned char direction, unsigned char suite,
                                const unsigned char *secret, size_t len) {
  sctls_hs_event *event = calloc(1, sizeof *event);
  if (event == NULL) {
    return 0;
  }
  unsigned char *copy = malloc(len > 0 ? len : 1);
  if (copy == NULL) {
    free(event);
    return 0;
  }
  if (len > 0) {
    memcpy(copy, secret, len);
  }
  event->kind = SCTLS_HS_EVENT_SECRET;
  event->phase = phase;
  event->direction = direction;
  event->suite = suite;
  event->data = copy;
  event->len = len;
  return sctls_hs_event_append(session, event);
}

static int sctls_hs_push_complete(sctls_hs_session *session, const unsigned char *alpn,
                                  size_t alpn_len, unsigned char suite, int ext_present,
                                  const unsigned char *ext_data, size_t ext_len) {
  sctls_hs_event *event = calloc(1, sizeof *event);
  if (event == NULL) {
    return 0;
  }
  unsigned char *alpn_copy = malloc(alpn_len > 0 ? alpn_len : 1);
  unsigned char *ext_copy = NULL;
  if (alpn_copy == NULL) {
    free(event);
    return 0;
  }
  if (alpn_len > 0) {
    memcpy(alpn_copy, alpn, alpn_len);
  }
  if (ext_present && ext_len > 0) {
    ext_copy = malloc(ext_len);
    if (ext_copy == NULL) {
      free(alpn_copy);
      free(event);
      return 0;
    }
    memcpy(ext_copy, ext_data, ext_len);
  }
  event->kind = SCTLS_HS_EVENT_COMPLETE;
  event->suite = suite;
  event->data = alpn_copy;
  event->len = alpn_len;
  event->ext_present = ext_present;
  event->ext_data = ext_copy;
  event->ext_len = ext_len;
  return sctls_hs_event_append(session, event);
}

static int sctls_hs_push_input(sctls_hs_session *session, unsigned char phase,
                               const unsigned char *data, size_t len) {
  if (len == 0) {
    return 1;
  }
  sctls_hs_buf *buffer = malloc(sizeof *buffer);
  if (buffer == NULL) {
    return 0;
  }
  unsigned char *copy = malloc(len);
  if (copy == NULL) {
    free(buffer);
    return 0;
  }
  memcpy(copy, data, len);
  buffer->data = copy;
  buffer->len = len;
  buffer->next = NULL;
  if (session->in_tail[phase] != NULL) {
    session->in_tail[phase]->next = buffer;
  } else {
    session->in_head[phase] = buffer;
  }
  session->in_tail[phase] = buffer;
  return 1;
}

/* Parse TLS handshake message framing over one phase's incoming bytes: a 4-byte type/length header followed by
   the body length, across arbitrary feed chunk boundaries and multiple messages per feed. The body is skipped by
   its declared length so payload bytes are never scanned. Returns 1 when an application-phase KeyUpdate message
   type is parsed. */
static int sctls_hs_frame_bytes(sctls_hs_framer *framer, unsigned char phase,
                                const unsigned char *data, size_t len) {
  size_t offset = 0;
  while (offset < len) {
    if (framer->header_have < 4) {
      size_t take = 4 - framer->header_have;
      if (take > len - offset) {
        take = len - offset;
      }
      memcpy(framer->header + framer->header_have, data + offset, take);
      framer->header_have += take;
      offset += take;
      if (framer->header_have < 4) {
        continue;
      }
      framer->body_remaining = ((uint32_t)framer->header[1] << 16)
                               | ((uint32_t)framer->header[2] << 8)
                               | (uint32_t)framer->header[3];
      if (phase == SCTLS_HS_PHASE_APPLICATION && framer->header[0] == 24) {
        framer->key_update_pending = 1;
      }
      if (framer->body_remaining == 0) {
        if (framer->key_update_pending) {
          return 1;
        }
        framer->header_have = 0;
      }
    } else {
      size_t skip = framer->body_remaining;
      if (skip > len - offset) {
        skip = len - offset;
      }
      offset += skip;
      framer->body_remaining -= (uint32_t)skip;
      if (framer->body_remaining == 0) {
        if (framer->key_update_pending) {
          return 1;
        }
        framer->header_have = 0;
      }
    }
  }
  return 0;
}

static int sctls_hs_phase_from_level(uint32_t level, unsigned char *phase_out) {
  switch (level) {
  case OSSL_RECORD_PROTECTION_LEVEL_NONE:
    *phase_out = SCTLS_HS_PHASE_PLAINTEXT;
    return 1;
  case OSSL_RECORD_PROTECTION_LEVEL_EARLY:
    *phase_out = SCTLS_HS_PHASE_EARLY;
    return 1;
  case OSSL_RECORD_PROTECTION_LEVEL_HANDSHAKE:
    *phase_out = SCTLS_HS_PHASE_HANDSHAKE;
    return 1;
  case OSSL_RECORD_PROTECTION_LEVEL_APPLICATION:
    *phase_out = SCTLS_HS_PHASE_APPLICATION;
    return 1;
  default:
    return 0;
  }
}

static const char *sctls_hs_suite_name(unsigned char tag) {
  switch (tag) {
  case SCTLS_HS_SUITE_AES128_GCM_SHA256:
    return "TLS_AES_128_GCM_SHA256";
  case SCTLS_HS_SUITE_CHACHA20_POLY1305_SHA256:
    return "TLS_CHACHA20_POLY1305_SHA256";
  case SCTLS_HS_SUITE_AES256_GCM_SHA384:
    return "TLS_AES_256_GCM_SHA384";
  default:
    return NULL;
  }
}

/* Build OpenSSL's colon-separated TLS 1.3 cipher-suite list from the caller's ordered tags. Returns 1 with
   `*out` owned by the caller, 0 for an empty or unknown list, and -1 when allocation fails. */
static int sctls_hs_suites_string(const unsigned char *tags, size_t count, char **out) {
  *out = NULL;
  if (count == 0) {
    return 0;
  }
  size_t total = 0;
  for (size_t i = 0; i < count; i++) {
    const char *name = sctls_hs_suite_name(tags[i]);
    if (name == NULL) {
      return 0;
    }
    total += strlen(name);
    if (i + 1 < count) {
      total += 1;
    }
  }
  char *string = malloc(total + 1);
  if (string == NULL) {
    return -1;
  }
  size_t used = 0;
  for (size_t i = 0; i < count; i++) {
    const char *name = sctls_hs_suite_name(tags[i]);
    size_t length = strlen(name);
    memcpy(string + used, name, length);
    used += length;
    if (i + 1 < count) {
      string[used++] = ':';
    }
  }
  string[used] = '\0';
  *out = string;
  return 1;
}

static int sctls_hs_suite_for_ssl(SSL *ssl, unsigned char *suite_out) {
  const SSL_CIPHER *cipher = SSL_get_current_cipher(ssl);
  if (cipher == NULL) {
    cipher = SSL_get_pending_cipher(ssl);
  }
  if (cipher == NULL) {
    return 0;
  }
  switch (SSL_CIPHER_get_protocol_id(cipher)) {
  case 0x1301:
    *suite_out = SCTLS_HS_SUITE_AES128_GCM_SHA256;
    return 1;
  case 0x1302:
    *suite_out = SCTLS_HS_SUITE_AES256_GCM_SHA384;
    return 1;
  case 0x1303:
    *suite_out = SCTLS_HS_SUITE_CHACHA20_POLY1305_SHA256;
    return 1;
  default:
    return 0;
  }
}

/* Outbound handshake message bytes are queued with the current write phase. */
static int sctls_hs_crypto_send(SSL *ssl, const unsigned char *buf, size_t buf_len,
                                size_t *consumed, void *arg) {
  sctls_hs_session *session = arg;
  (void)ssl;
  if (!sctls_hs_push_output(session, session->write_phase, buf, buf_len)) {
    session->internal_error = SCTLS_ERROR_ALLOCATION;
    return 0;
  }
  *consumed = buf_len;
  return 1;
}

/* Inbound handshake message bytes come from the queue of the current read phase. A pointer stays valid until
   OpenSSL releases it; a zero-length result asks OpenSSL to retry later. */
static int sctls_hs_crypto_recv(SSL *ssl, const unsigned char **buf, size_t *bytes_read, void *arg) {
  sctls_hs_session *session = arg;
  (void)ssl;
  int phase = session->read_phase;
  if (phase < 0 || phase > 3 || session->in_head[phase] == NULL) {
    *buf = NULL;
    *bytes_read = 0;
    return 1;
  }
  *buf = session->in_head[phase]->data;
  *bytes_read = session->in_head[phase]->len;
  session->provided_phase = phase;
  return 1;
}

static int sctls_hs_crypto_release(SSL *ssl, size_t bytes_read, void *arg) {
  sctls_hs_session *session = arg;
  (void)ssl;
  int phase = session->provided_phase;
  if (phase >= 0 && phase <= 3 && session->in_head[phase] != NULL) {
    sctls_hs_buf *buffer = session->in_head[phase];
    if (bytes_read >= buffer->len) {
      session->in_head[phase] = buffer->next;
      if (session->in_head[phase] == NULL) {
        session->in_tail[phase] = NULL;
      }
      free(buffer->data);
      free(buffer);
    } else if (bytes_read > 0) {
      memmove(buffer->data, buffer->data + bytes_read, buffer->len - bytes_read);
      buffer->len -= bytes_read;
    }
  }
  session->provided_phase = -1;
  return 1;
}

/* The secret callback establishes the current read/write phase, queues a `Secret` event with the TLS-named
   direction and negotiated cipher suite, and never interprets the bytes. */
static int sctls_hs_yield_secret(SSL *ssl, uint32_t prot_level, int direction,
                                 const unsigned char *secret, size_t secret_len, void *arg) {
  sctls_hs_session *session = arg;
  unsigned char phase;
  if (!sctls_hs_phase_from_level(prot_level, &phase)) {
    return 0;
  }
  if (direction != 0 && direction != 1) {
    return 0;
  }
  if (direction == 0) {
    session->read_phase = phase;
  } else {
    session->write_phase = phase;
  }
  unsigned char suite;
  if (!sctls_hs_suite_for_ssl(ssl, &suite)) {
    return 0;
  }
  unsigned char tls_direction;
  if (session->role == SCTLS_HS_ROLE_CLIENT) {
    tls_direction = direction == 1 ? SCTLS_HS_DIRECTION_CLIENT_TO_SERVER
                                   : SCTLS_HS_DIRECTION_SERVER_TO_CLIENT;
  } else {
    tls_direction = direction == 1 ? SCTLS_HS_DIRECTION_SERVER_TO_CLIENT
                                   : SCTLS_HS_DIRECTION_CLIENT_TO_SERVER;
  }
  if (!sctls_hs_push_secret(session, phase, tls_direction, suite, secret, secret_len)) {
    session->internal_error = SCTLS_ERROR_ALLOCATION;
    return 0;
  }
  return 1;
}

/* The peer extension 0x39 callback is called only when the peer actually sent the extension; an empty extension
   calls it with length zero, so presence and payload length stay distinct. */
static int sctls_hs_got_transport_params(SSL *ssl, const unsigned char *params,
                                         size_t params_len, void *arg) {
  sctls_hs_session *session = arg;
  (void)ssl;
  unsigned char *copy = NULL;
  if (params_len > 0) {
    copy = malloc(params_len);
    if (copy == NULL) {
      session->internal_error = SCTLS_ERROR_ALLOCATION;
      return 0;
    }
    memcpy(copy, params, params_len);
  }
  free(session->peer_ext_data);
  session->peer_ext_data = copy;
  session->peer_ext_len = params_len;
  session->peer_ext_present = 1;
  return 1;
}

/* An outbound alert is recorded as the last alert code and never enters the handshake output queue. */
static int sctls_hs_alert(SSL *ssl, unsigned char alert_code, void *arg) {
  sctls_hs_session *session = arg;
  (void)ssl;
  session->alert_seen = 1;
  session->last_alert = alert_code;
  return 1;
}

static const OSSL_DISPATCH sctls_hs_dispatch[] = {
    {OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_SEND, (void (*)(void))sctls_hs_crypto_send},
    {OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RECV_RCD, (void (*)(void))sctls_hs_crypto_recv},
    {OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RELEASE_RCD, (void (*)(void))sctls_hs_crypto_release},
    {OSSL_FUNC_SSL_QUIC_TLS_YIELD_SECRET, (void (*)(void))sctls_hs_yield_secret},
    {OSSL_FUNC_SSL_QUIC_TLS_GOT_TRANSPORT_PARAMS, (void (*)(void))sctls_hs_got_transport_params},
    {OSSL_FUNC_SSL_QUIC_TLS_ALERT, (void (*)(void))sctls_hs_alert},
    {0, NULL},
};

/* Classify a failed handshake step with the trust, version, and identity taxonomy of the record-stream
   session; a hostname mismatch is reported only for the client role because the server role has no hostname
   check. A server that saw the client omit the required client certificate reports `*peer_required = 1` so the
   caller returns the distinct `peerCertificateRequired` error. The error queue is drained here. */
static unsigned sctls_hs_classify_failure(sctls_hs_session *session, int *peer_required) {
  *peer_required = 0;
  if (session->internal_error != 0) {
    ERR_clear_error();
    return (unsigned)session->internal_error;
  }
  sctls_error_facts facts = sctls_read_error_facts();
  if (session->role == SCTLS_HS_ROLE_SERVER && facts.peer_certificate_missing) {
    *peer_required = 1;
    return SCTLS_ERROR_HANDSHAKE;
  }
  long verify = SSL_get_verify_result(session->ssl);
  if (verify != X509_V_OK) {
    ERR_clear_error();
    if (session->role == SCTLS_HS_ROLE_CLIENT
        && (verify == X509_V_ERR_HOSTNAME_MISMATCH
            || verify == X509_V_ERR_IP_ADDRESS_MISMATCH)) {
      return SCTLS_ERROR_HOSTNAME_MISMATCH;
    }
    return SCTLS_ERROR_UNTRUSTED_CA;
  }
  if (facts.version) {
    return SCTLS_ERROR_PROTOCOL_VERSION;
  }
  if (facts.identity_required) {
    return SCTLS_ERROR_CLIENT_IDENTITY_REQUIRED;
  }
  if (facts.unexpected_eof) {
    return SCTLS_ERROR_TRUNCATED;
  }
  return SCTLS_ERROR_HANDSHAKE;
}

/* Server-role ALPN selection: choose the first protocol of the server's configured preference list that the
   client offered. With no common protocol, or an empty or malformed client list, fail the handshake with the
   no-application-protocol alert. */
static int sctls_hs_alpn_select(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                                const unsigned char *in, unsigned int inlen, void *arg) {
  sctls_hs_session *session = arg;
  (void)ssl;
  const unsigned char *server = session->alpn_offer;
  size_t server_length = session->alpn_offer_length;
  size_t server_offset = 0;
  while (server != NULL && server_offset < server_length) {
    size_t server_token = server[server_offset];
    server_offset += 1;
    if (server_token == 0 || server_token > server_length - server_offset) {
      break;
    }
    size_t client_offset = 0;
    while (client_offset < (size_t)inlen) {
      size_t client_token = in[client_offset];
      client_offset += 1;
      if (client_token == 0 || client_token > (size_t)inlen - client_offset) {
        break;
      }
      if (client_token == server_token
          && memcmp(server + server_offset, in + client_offset, server_token) == 0) {
        *out = in + client_offset;
        *outlen = (unsigned char)server_token;
        return SSL_TLSEXT_ERR_OK;
      }
      client_offset += client_token;
    }
    server_offset += server_token;
  }
  return SSL_TLSEXT_ERR_ALERT_FATAL;
}

/* Validate the authenticated handshake result, check the ALPN selection against the offer, and queue the one
   completion event carrying the negotiated protocol, cipher suite, and peer extension payload. Both roles
   require a peer selection made from the configured protocol list; the server has no hostname check on its
   client certificate. */
static lean_object *sctls_hs_finish_handshake(sctls_hs_session *session) {
  long verify = SSL_get_verify_result(session->ssl);
  if (verify != X509_V_OK) {
    session->failed = 1;
    ERR_clear_error();
    unsigned tag = (session->role == SCTLS_HS_ROLE_CLIENT
                    && (verify == X509_V_ERR_HOSTNAME_MISMATCH
                        || verify == X509_V_ERR_IP_ADDRESS_MISMATCH))
                       ? SCTLS_ERROR_HOSTNAME_MISMATCH
                       : SCTLS_ERROR_UNTRUSTED_CA;
    return sctls_hs_refusal(session, tag);
  }
  const unsigned char *selected = NULL;
  unsigned int selected_length = 0;
  SSL_get0_alpn_selected(session->ssl, &selected, &selected_length);
  if (selected_length == 0
      || !sctls_alpn_selection_valid(session->alpn_offer, session->alpn_offer_length,
                                     selected, (size_t)selected_length)) {
    session->failed = 1;
    return sctls_hs_refusal(session, SCTLS_ERROR_HANDSHAKE);
  }
  unsigned char suite;
  if (!sctls_hs_suite_for_ssl(session->ssl, &suite)) {
    session->failed = 1;
    return sctls_hs_refusal(session, SCTLS_ERROR_HANDSHAKE);
  }
  if (!sctls_hs_push_complete(session, selected, (size_t)selected_length, suite,
                              session->peer_ext_present, session->peer_ext_data,
                              session->peer_ext_len)) {
    session->internal_error = SCTLS_ERROR_ALLOCATION;
    session->failed = 1;
    return sctls_hs_refusal(session, SCTLS_ERROR_ALLOCATION);
  }
  session->complete = 1;
  return sctls_hs_io_ok_unit();
}

/*! ## Open one handshake session

Validates the role's configuration with the shared policy: the client role requires a nonempty host and refuses
server identity fields; the server role requires its certificate/key pair and refuses client identity fields
while allowing an empty host. Both roles refuse an empty ALPN offer, an empty or unknown cipher-suite list, a
path carrying an embedded NUL, and the shared `caFile`, trust-store, and identity checks before any handshake
byte. Server identity load or match failures return the direct `serverCertificate`, `serverKey`, or
`serverKeyCheck` errors. TLS 1.3 minimum and maximum are fixed, verification is `SSL_VERIFY_PEER` (plus
`SSL_VERIFY_FAIL_IF_NO_PEER_CERT` for the server role), session tickets are suppressed, and the local extension
0x39 payload is registered with OpenSSL's QUIC-TLS transport-parameter API. Returns the handle or the typed
refusal, releasing everything allocated on failure. */
LEAN_EXPORT lean_object *sctls_hs_new(b_lean_obj_arg host_obj, b_lean_obj_arg ca_obj,
                                      b_lean_obj_arg cert_obj, b_lean_obj_arg key_obj,
                                      b_lean_obj_arg server_cert_obj,
                                      b_lean_obj_arg server_key_obj,
                                      b_lean_obj_arg alpn_obj, b_lean_obj_arg suites_obj,
                                      b_lean_obj_arg ext_obj, uint8_t post_handshake_auth,
                                      uint8_t is_server) {
  int role_server = is_server != 0;
  size_t host_length = lean_string_size(host_obj) - 1;
  const char *host = lean_string_cstr(host_obj);
  size_t ca_length = 0;
  const char *ca_file = sctls_option_string(ca_obj, &ca_length);
  size_t cert_length = 0;
  const char *cert_file = sctls_option_string(cert_obj, &cert_length);
  size_t key_length = 0;
  const char *key_file = sctls_option_string(key_obj, &key_length);
  size_t server_cert_length = 0;
  const char *server_cert_file = sctls_option_string(server_cert_obj, &server_cert_length);
  size_t server_key_length = 0;
  const char *server_key_file = sctls_option_string(server_key_obj, &server_key_length);
  size_t alpn_csv_length = lean_string_size(alpn_obj) - 1;
  const char *alpn_csv = lean_string_cstr(alpn_obj);
  size_t suites_length = lean_sarray_size(suites_obj);
  const unsigned char *suites = lean_sarray_cptr(suites_obj);
  size_t ext_length = lean_sarray_size(ext_obj);
  const unsigned char *ext_data = lean_sarray_cptr(ext_obj);

  const char *local_cert_file = role_server ? server_cert_file : cert_file;
  const char *local_key_file = role_server ? server_key_file : key_file;

  unsigned char *alpn_wire = NULL;
  size_t alpn_length = 0;
  char *suites_string = NULL;
  SSL_CTX *ctx = NULL;
  SSL *ssl = NULL;
  sctls_hs_session *session = NULL;
  char *remembered = NULL;
  unsigned char *local_ext = NULL;
  unsigned failure = SCTLS_ERROR_ALLOCATION;

  ERR_clear_error();

  if (suites_length == 0 || alpn_csv_length == 0
      || (ca_file != NULL && sctls_bytes_have_nul(ca_file, ca_length))
      || sctls_bytes_have_nul(alpn_csv, alpn_csv_length)) {
    failure = SCTLS_ERROR_SETUP;
    goto fail;
  }
  if (role_server) {
    if (cert_file != NULL || key_file != NULL
        || server_cert_file == NULL || server_key_file == NULL
        || sctls_bytes_have_nul(server_cert_file, server_cert_length)
        || sctls_bytes_have_nul(server_key_file, server_key_length)) {
      failure = SCTLS_ERROR_SETUP;
      goto fail;
    }
  } else {
    if (host_length == 0 || sctls_bytes_have_nul(host, host_length)
        || server_cert_file != NULL || server_key_file != NULL
        || (cert_file == NULL) != (key_file == NULL)
        || (cert_file != NULL && sctls_bytes_have_nul(cert_file, cert_length))
        || (key_file != NULL && sctls_bytes_have_nul(key_file, key_length))) {
      failure = SCTLS_ERROR_SETUP;
      goto fail;
    }
  }
  switch (sctls_alpn_wire(alpn_csv, alpn_csv_length, &alpn_wire, &alpn_length)) {
  case 1:
    break;
  case 0:
    failure = SCTLS_ERROR_SETUP;
    goto fail;
  default:
    failure = SCTLS_ERROR_ALLOCATION;
    goto fail;
  }
  switch (sctls_hs_suites_string(suites, suites_length, &suites_string)) {
  case 1:
    break;
  case 0:
    failure = SCTLS_ERROR_SETUP;
    goto fail;
  default:
    failure = SCTLS_ERROR_ALLOCATION;
    goto fail;
  }

  ctx = SSL_CTX_new(role_server ? TLS_server_method() : TLS_client_method());
  if (ctx == NULL) {
    failure = SCTLS_ERROR_ALLOCATION;
    goto fail;
  }
  if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1
      || SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1) {
    failure = SCTLS_ERROR_SETUP;
    goto fail;
  }
  if (role_server) {
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
  } else {
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
  }
  SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_TICKET);
  SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
  /* No NewSessionTicket or resumption state is exposed; suppress ticket issuance, the legacy
     session_ticket ClientHello extension, and caching. */
  (void)SSL_CTX_set_num_tickets(ctx, 0);
  SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
  if (SSL_CTX_set_ciphersuites(ctx, suites_string) != 1) {
    failure = SCTLS_ERROR_SETUP;
    goto fail;
  }
  if (!sctls_load_credentials(ctx, ca_file, local_cert_file, local_key_file, &failure)) {
    goto fail;
  }

  session = calloc(1, sizeof *session);
  remembered = malloc(host_length + 1);
  local_ext = malloc(ext_length > 0 ? ext_length : 1);
  if (session == NULL || remembered == NULL || local_ext == NULL) {
    failure = SCTLS_ERROR_ALLOCATION;
    goto fail;
  }
  if (ext_length > 0) {
    memcpy(local_ext, ext_data, ext_length);
  }
  memcpy(remembered, host, host_length + 1);
  if (role_server) {
    SSL_CTX_set_alpn_select_cb(ctx, sctls_hs_alpn_select, session);
  }

  ssl = SSL_new(ctx);
  if (ssl == NULL) {
    failure = SCTLS_ERROR_ALLOCATION;
    goto fail;
  }
  if (role_server) {
    SSL_set_accept_state(ssl);
  } else {
    SSL_set_connect_state(ssl);
    if (post_handshake_auth != 0) {
      SSL_set_post_handshake_auth(ssl, 1);
    }
    if (!sctls_configure_host_alpn(ssl, host, host_length, alpn_wire, alpn_length)) {
      failure = SCTLS_ERROR_SETUP;
      goto fail;
    }
  }
  session->ctx = ctx;
  session->ssl = ssl;
  session->host = remembered;
  remembered = NULL;
  session->alpn_offer = alpn_wire;
  session->alpn_offer_length = alpn_length;
  alpn_wire = NULL;
  session->local_ext = local_ext;
  session->local_ext_len = ext_length;
  local_ext = NULL;
  session->role = role_server ? SCTLS_HS_ROLE_SERVER : SCTLS_HS_ROLE_CLIENT;
  session->read_phase = SCTLS_HS_PHASE_PLAINTEXT;
  session->write_phase = SCTLS_HS_PHASE_PLAINTEXT;
  session->provided_phase = -1;

  if (SSL_set_quic_tls_cbs(ssl, sctls_hs_dispatch, session) != 1) {
    failure = SCTLS_ERROR_SETUP;
    goto fail;
  }
  if (SSL_set_quic_tls_transport_params(ssl, session->local_ext, session->local_ext_len) != 1) {
    failure = SCTLS_ERROR_SETUP;
    goto fail;
  }
  free(suites_string);
  return sctls_io_ok(sctls_mk_except_ok(lean_box_usize((size_t)session)));

fail:
  free(suites_string);
  free(alpn_wire);
  free(remembered);
  free(local_ext);
  if (session != NULL) {
    free(session->host);
    free(session->alpn_offer);
    free(session->local_ext);
    free(session);
  }
  if (ssl != NULL) {
    SSL_free(ssl);
  }
  if (ctx != NULL) {
    SSL_CTX_free(ctx);
  }
  if (role_server) {
    if (failure == SCTLS_ERROR_CLIENT_CERTIFICATE) {
      return sctls_hs_io_direct_error(SCTLS_HS_ERROR_SERVER_CERTIFICATE);
    }
    if (failure == SCTLS_ERROR_CLIENT_KEY) {
      return sctls_hs_io_direct_error(SCTLS_HS_ERROR_SERVER_KEY);
    }
    if (failure == SCTLS_ERROR_CLIENT_KEY_CHECK) {
      return sctls_hs_io_direct_error(SCTLS_HS_ERROR_SERVER_KEY_CHECK);
    }
  }
  return sctls_hs_io_refused(failure, 0, 0);
}

/*! ## Feed handshake message bytes at a TLS phase

The phase must match the handshake's current read phase and cannot be `early` before 0-RTT exists; an
inconsistent phase is refused as `handshake` without ending the session or queueing bytes. Each phase's framing
state is updated across feed chunk boundaries; an application-phase KeyUpdate message type terminally refuses
with the distinct `keyUpdate` error. */
LEAN_EXPORT lean_object *sctls_hs_feed(size_t handle, size_t phase, b_lean_obj_arg bytes) {
  sctls_hs_session *session = (sctls_hs_session *)handle;
  if (session->key_update_terminal) {
    return sctls_hs_io_key_update();
  }
  if (phase > 3 || phase == SCTLS_HS_PHASE_EARLY
      || phase != (size_t)session->read_phase) {
    return sctls_hs_refusal(session, SCTLS_ERROR_HANDSHAKE);
  }
  size_t length = lean_sarray_size(bytes);
  const unsigned char *data = lean_sarray_cptr(bytes);
  if (sctls_hs_frame_bytes(&session->frame[phase], (unsigned char)phase, data, length)) {
    session->failed = 1;
    session->key_update_terminal = 1;
    return sctls_hs_io_key_update();
  }
  if (!sctls_hs_push_input(session, (unsigned char)phase, data, length)) {
    session->internal_error = SCTLS_ERROR_ALLOCATION;
    return sctls_hs_refusal(session, SCTLS_ERROR_ALLOCATION);
  }
  return sctls_hs_io_ok_unit();
}

/*! ## Drive the handshake

Runs one non-blocking handshake step, or processes post-handshake messages after completion. Callbacks queue
outbound message chunks, secrets, and the completion event. A refusal is returned once with the last outbound
alert code; its session becomes terminal for protocol calls. */
LEAN_EXPORT lean_object *sctls_hs_drive(size_t handle) {
  sctls_hs_session *session = (sctls_hs_session *)handle;
  if (session->key_update_terminal) {
    return sctls_hs_io_key_update();
  }
  ERR_clear_error();
  if (!session->complete) {
    int result = SSL_do_handshake(session->ssl);
    if (result == 1) {
      return sctls_hs_finish_handshake(session);
    }
    int error = SSL_get_error(session->ssl, result);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE
        || error == SSL_ERROR_WANT_CLIENT_HELLO_CB || error == SSL_ERROR_WANT_X509_LOOKUP
        || error == SSL_ERROR_WANT_RETRY_VERIFY) {
      if (session->internal_error != 0) {
        unsigned tag = (unsigned)session->internal_error;
        session->failed = 1;
        return sctls_hs_refusal(session, tag);
      }
      return sctls_hs_io_ok_unit();
    }
    int peer_required = 0;
    unsigned failure = sctls_hs_classify_failure(session, &peer_required);
    session->failed = 1;
    if (peer_required) {
      return sctls_hs_io_peer_required(session);
    }
    return sctls_hs_refusal(session, failure);
  }

  int result = SSL_read(session->ssl, NULL, 0);
  if (result > 0) {
    return sctls_hs_io_ok_unit();
  }
  int error = SSL_get_error(session->ssl, result);
  if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE
      || error == SSL_ERROR_ZERO_RETURN) {
    if (session->internal_error != 0) {
      unsigned tag = (unsigned)session->internal_error;
      session->failed = 1;
      return sctls_hs_refusal(session, tag);
    }
    return sctls_hs_io_ok_unit();
  }
  int peer_required = 0;
  unsigned failure = sctls_hs_classify_failure(session, &peer_required);
  session->failed = 1;
  if (peer_required) {
    return sctls_hs_io_peer_required(session);
  }
  return sctls_hs_refusal(session, failure);
}

/*! ## Copy and clear queued handshake events

Builds `Event.output`, `Event.secret`, and `Event.complete` values from the native queue in order. Layouts match
the Lean declarations: `Secret` stores `bytes` as object field 0 and the three unboxed enumeration fields as
scalar bytes after it; `Complete` stores `alpn` and `extensionPayload` as object fields 0 and 1 and `suite` as a
scalar byte after them; `Event` holds its payload as object field 0. */
LEAN_EXPORT lean_object *sctls_hs_drain(size_t handle) {
  sctls_hs_session *session = (sctls_hs_session *)handle;
  lean_object *events = lean_mk_empty_array();
  sctls_hs_event *event = session->ev_head;
  session->ev_head = NULL;
  session->ev_tail = NULL;
  while (event != NULL) {
    sctls_hs_event *next = event->next;
    lean_object *lean_event;
    if (event->kind == SCTLS_HS_EVENT_OUTPUT) {
      lean_event = lean_alloc_ctor(SCTLS_HS_EVENT_OUTPUT, 1, 1);
      lean_ctor_set(lean_event, 0, sctls_mk_byte_array(event->data, event->len));
      lean_ctor_set_uint8(lean_event, sizeof(void*) * 1, event->phase);
    } else if (event->kind == SCTLS_HS_EVENT_SECRET) {
      lean_object *secret = lean_alloc_ctor(0, 1, 3);
      lean_ctor_set(secret, 0, sctls_mk_byte_array(event->data, event->len));
      lean_ctor_set_uint8(secret, sizeof(void*) * 1, event->phase);
      lean_ctor_set_uint8(secret, sizeof(void*) * 1 + 1, event->direction);
      lean_ctor_set_uint8(secret, sizeof(void*) * 1 + 2, event->suite);
      lean_event = lean_alloc_ctor(SCTLS_HS_EVENT_SECRET, 1, 0);
      lean_ctor_set(lean_event, 0, secret);
    } else {
      lean_object *complete = lean_alloc_ctor(0, 2, 1);
      lean_ctor_set(complete, 0, lean_mk_string_from_bytes((const char *)event->data, event->len));
      lean_object *extension;
      if (event->ext_present) {
        extension = lean_alloc_ctor(1, 1, 0);
        lean_ctor_set(extension, 0, sctls_mk_byte_array(event->ext_data, event->ext_len));
      } else {
        extension = lean_box(0);
      }
      lean_ctor_set(complete, 1, extension);
      lean_ctor_set_uint8(complete, sizeof(void*) * 2, event->suite);
      lean_event = lean_alloc_ctor(SCTLS_HS_EVENT_COMPLETE, 1, 0);
      lean_ctor_set(lean_event, 0, complete);
    }
    events = lean_array_push(events, lean_event);
    free(event->data);
    free(event->ext_data);
    free(event);
    event = next;
  }
  return sctls_io_ok(events);
}

/*! ## Discard queued handshake state

Clears queued events and input immediately and marks the session aborted. The native objects remain allocated
until `sctls_hs_free`. */
LEAN_EXPORT lean_object *sctls_hs_abort(size_t handle) {
  sctls_hs_session *session = (sctls_hs_session *)handle;
  if (session != NULL) {
    session->aborted = 1;
    sctls_hs_clear_events(session);
    sctls_hs_clear_inputs(session);
  }
  return sctls_io_unit();
}

/*! ## Release the handshake session

Frees every queue, the session object, its OpenSSL context and SSL object, and the remembered name, ALPN wire
offer, local extension payload, and peer extension payload. This is the only release of a handshake session. */
LEAN_EXPORT lean_object *sctls_hs_free(size_t handle) {
  sctls_hs_session *session = (sctls_hs_session *)handle;
  if (session != NULL) {
    sctls_hs_clear_events(session);
    sctls_hs_clear_inputs(session);
    if (session->ssl != NULL) {
      SSL_free(session->ssl);
    }
    if (session->ctx != NULL) {
      SSL_CTX_free(session->ctx);
    }
    free(session->host);
    free(session->alpn_offer);
    free(session->local_ext);
    free(session->peer_ext_data);
    free(session);
  }
  return sctls_io_unit();
}

/*! ## Server record-stream sessions

One server context is a validated, immutable `SSL_CTX` over `TLS_server_method()` with TLS 1.3 as both its
minimum and maximum version. Its wrapper is atomically reference-counted: the context handle holds one reference,
each session acquires another in `sctls_srv_new`, and the wrapper's `SSL_CTX` is disposed only when the last
holder releases it. Each session is one `SSL` object over two memory BIOs in the accept state with its own
per-`SSL` alert state attached through one process-global `SSL_get_ex_new_index` slot. A session produces no
handshake bytes, queue no output, and performs no I/O when created; it is driven by the caller with
`handshake`, `feed`, `inputEof`, `takeOutput`, `read`, `write`, and `shutdown`.

Server refusals use `Tls.Server.Error`: `refused` carries a shared `Tls.Error` tag and the associated alert,
`serverCertificate`, `serverKey`, and `serverKeyCheck` are the nullary server-identity refusals, the ALPN and
client-certificate constructors carry the associated alert, and `writeAfterShutdown` is the nullary write
refusal. The associated alert is the last outbound alert the session attempted to send (captured by the info
callback), or, when the session sent none and a peer-stated fatal alert caused the refusal, the peer's fatal
alert description; otherwise the field is `none`. */

typedef struct {
  SSL_CTX *ctx;
  unsigned char *alpn_wire;
  size_t alpn_length;
  unsigned alpn_policy;
  int require_client_cert;
  int refs;
} sctls_srv_ctx;

typedef struct {
  int outbound_seen;
  unsigned char outbound_alert;
  int inbound_seen;
  unsigned char inbound_alert;
} sctls_srv_alert_state;

typedef struct {
  SSL *ssl;
  sctls_srv_ctx *ctx;
  sctls_srv_alert_state *alert;
  int complete;
  int failure_recorded;
  int failure_peer_alert;
  unsigned failure_srv_tag;
  unsigned failure_tls_tag;
  int failure_alert_seen;
  unsigned char failure_alert;
} sctls_srv_session;

typedef struct {
  unsigned srv_tag;
  unsigned tls_tag;
  int alert_seen;
  unsigned char alert;
} sctls_srv_error_info;

/* One process-global `SSL_get_ex_new_index` slot for per-`SSL` alert state. Initialization is lazy and atomic;
   a lost race creates an unused index and adopts the winner's. */
static int sctls_srv_alert_index = -1;

static int sctls_srv_alert_index_ensure(void) {
  int index = __atomic_load_n(&sctls_srv_alert_index, __ATOMIC_ACQUIRE);
  if (index >= 0) {
    return index;
  }
  index = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
  if (index < 0) {
    return -1;
  }
  int expected = -1;
  if (!__atomic_compare_exchange_n(&sctls_srv_alert_index, &expected, index, 0,
                                   __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) {
    return expected;
  }
  return index;
}

/* The info callback resolves per-`SSL` state through `SSL_get_ex_data`, never through a context-global variable,
   so sessions sharing one context stay isolated. Outbound alerts are recorded as the last write alert; inbound
   alerts are recorded only when the peer's alert is fatal. */
static void sctls_srv_info_callback(const SSL *ssl, int where, int ret) {
  if ((where & SSL_CB_ALERT) == 0 || ssl == NULL) {
    return;
  }
  int index = __atomic_load_n(&sctls_srv_alert_index, __ATOMIC_ACQUIRE);
  if (index < 0) {
    return;
  }
  sctls_srv_alert_state *state = (sctls_srv_alert_state *)SSL_get_ex_data(ssl, index);
  if (state == NULL) {
    return;
  }
  unsigned char description = (unsigned char)(ret & 0xff);
  unsigned int level = (unsigned int)((ret >> 8) & 0xff);
  if ((where & SSL_CB_WRITE) != 0) {
    state->outbound_seen = 1;
    state->outbound_alert = description;
  } else if ((where & SSL_CB_READ) != 0 && level == SSL3_AL_FATAL) {
    state->inbound_seen = 1;
    state->inbound_alert = description;
  }
}

/* `Option UInt8` for an alert: `none` as boxed tag 0, `some` as a heap constructor carrying a boxed alert. */
static lean_object *sctls_srv_mk_option_alert(int alert_seen, unsigned char alert) {
  if (!alert_seen) {
    return lean_box(0);
  }
  lean_object *some = lean_alloc_ctor(1, 1, 0);
  lean_ctor_set(some, 0, lean_box((size_t)alert));
  return some;
}

/* One `Tls.Server.Error` value. `refused` is a heap constructor with one `Option UInt8` object field and one
   scalar `Tls.Error` tag byte at offset `sizeof(void*)`; tags 4-8 are heap constructors with one alert field;
   tags 1, 2, 3, and 9 are boxed nullary constructor indices. */
static lean_object *sctls_srv_mk_error(unsigned srv_tag, unsigned tls_tag, int alert_seen,
                                       unsigned char alert) {
  switch (srv_tag) {
  case SCTLS_SRV_ERROR_REFUSED: {
    lean_object *error = lean_alloc_ctor(SCTLS_SRV_ERROR_REFUSED, 1, 1);
    lean_ctor_set(error, 0, sctls_srv_mk_option_alert(alert_seen, alert));
    lean_ctor_set_uint8(error, sizeof(void *) * 1, (uint8_t)tls_tag);
    return error;
  }
  case SCTLS_SRV_ERROR_NO_COMMON_ALPN:
  case SCTLS_SRV_ERROR_PEER_CERTIFICATE_REQUIRED:
  case SCTLS_SRV_ERROR_PEER_CERTIFICATE_UNTRUSTED:
  case SCTLS_SRV_ERROR_PEER_CERTIFICATE_INVALID:
  case SCTLS_SRV_ERROR_PEER_CERTIFICATE_EXPIRED: {
    lean_object *error = lean_alloc_ctor(srv_tag, 1, 0);
    lean_ctor_set(error, 0, sctls_srv_mk_option_alert(alert_seen, alert));
    return error;
  }
  default:
    return lean_box(srv_tag);
  }
}

static lean_object *sctls_srv_io_error(unsigned srv_tag, unsigned tls_tag, int alert_seen,
                                       unsigned char alert) {
  lean_object *except = lean_alloc_ctor(0, 1, 0);
  lean_ctor_set(except, 0, sctls_srv_mk_error(srv_tag, tls_tag, alert_seen, alert));
  return lean_io_result_mk_ok(except);
}

static lean_object *sctls_srv_io_refused(unsigned tls_tag, int alert_seen, unsigned char alert) {
  return sctls_srv_io_error(SCTLS_SRV_ERROR_REFUSED, tls_tag, alert_seen, alert);
}

static lean_object *sctls_srv_io_direct_error(unsigned srv_tag) {
  lean_object *except = lean_alloc_ctor(0, 1, 0);
  lean_ctor_set(except, 0, lean_box(srv_tag));
  return lean_io_result_mk_ok(except);
}

static lean_object *sctls_srv_io_ok(lean_object *value) {
  return lean_io_result_mk_ok(sctls_mk_except_ok(value));
}

static lean_object *sctls_srv_io_unit_result(void) {
  return sctls_srv_io_ok(lean_box(0));
}

static lean_object *sctls_srv_io_error_info(const sctls_srv_error_info *info) {
  return sctls_srv_io_error(info->srv_tag, info->tls_tag, info->alert_seen, info->alert);
}

static lean_object *sctls_srv_mk_option_error_info(const sctls_srv_error_info *info) {
  lean_object *some = lean_alloc_ctor(1, 1, 0);
  lean_ctor_set(some, 0, sctls_srv_mk_error(info->srv_tag, info->tls_tag, info->alert_seen,
                                            info->alert));
  return some;
}

/* Whether a server ALPN CSV can be encoded as a wire preference list: empty is valid, and every token must be
   nonempty, at most 255 bytes, and free of an embedded NUL. */
static int sctls_srv_alpn_csv_valid(const char *csv, size_t csv_length) {
  if (csv_length == 0) {
    return 1;
  }
  if (csv_length >= UINT32_MAX || sctls_bytes_have_nul(csv, csv_length)) {
    return 0;
  }
  size_t start = 0;
  for (size_t cursor = 0; cursor <= csv_length; cursor++) {
    if (cursor == csv_length || csv[cursor] == ',') {
      size_t token = cursor - start;
      if (token == 0 || token > 255) {
        return 0;
      }
      start = cursor + 1;
    }
  }
  return 1;
}

static void sctls_srv_ctx_retain(sctls_srv_ctx *ctx) {
  __atomic_add_fetch(&ctx->refs, 1, __ATOMIC_RELAXED);
}

static void sctls_srv_ctx_release(sctls_srv_ctx *ctx) {
  if (ctx == NULL) {
    return;
  }
  if (__atomic_sub_fetch(&ctx->refs, 1, __ATOMIC_ACQ_REL) == 0) {
    if (ctx->ctx != NULL) {
      SSL_CTX_free(ctx->ctx);
    }
    free(ctx->alpn_wire);
    free(ctx);
  }
}

/* The ALPN select callback uses server preference order: the first configured protocol the client offered is
   selected, and no overlap is a fatal no_application_protocol alert. It is installed even for an empty server
   list under the allow-none policy, so any offered protocol still fails with alert 120. */
static int sctls_srv_alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                                    const unsigned char *in, unsigned int inlen, void *arg) {
  (void)ssl;
  sctls_srv_ctx *ctx = arg;
  const unsigned char *server = ctx->alpn_wire;
  size_t server_length = ctx->alpn_length;
  size_t server_offset = 0;
  while (server != NULL && server_offset < server_length) {
    size_t server_token = server[server_offset];
    server_offset += 1;
    if (server_token == 0 || server_token > server_length - server_offset) {
      break;
    }
    size_t client_offset = 0;
    while (client_offset < (size_t)inlen) {
      size_t client_token = in[client_offset];
      client_offset += 1;
      if (client_token == 0 || client_token > (size_t)inlen - client_offset) {
        break;
      }
      if (client_token == server_token
          && memcmp(server + server_offset, in + client_offset, server_token) == 0) {
        *out = in + client_offset;
        *outlen = (unsigned char)server_token;
        return SSL_TLSEXT_ERR_OK;
      }
      client_offset += client_token;
    }
    server_offset += server_token;
  }
  return SSL_TLSEXT_ERR_ALERT_FATAL;
}

/* The ClientHello callback enforces the no-ALPN policy under `require`: an absent extension, a zero-length
   extension, and an empty protocol list (`00 00`) are refused before ServerHello with alert 120. Under
   `allowNone` it accepts, leaving absent ALPN to complete with no selection and a present-but-empty encoding to
   OpenSSL's extension decoder (alert 50). */
static int sctls_srv_client_hello_cb(SSL *ssl, int *al, void *arg) {
  sctls_srv_ctx *ctx = arg;
  if (ctx->alpn_policy != SCTLS_SRV_ALPN_REQUIRE) {
    return SSL_CLIENT_HELLO_SUCCESS;
  }
  const unsigned char *extension = NULL;
  size_t extension_length = 0;
  int present = SSL_client_hello_get0_ext(
      ssl, TLSEXT_TYPE_application_layer_protocol_negotiation, &extension, &extension_length);
  int empty = !present || extension_length == 0
              || (extension_length == 2 && extension != NULL && extension[0] == 0
                  && extension[1] == 0);
  if (empty) {
    if (al != NULL) {
      *al = SSL_AD_NO_APPLICATION_PROTOCOL;
    }
    return SSL_CLIENT_HELLO_ERROR;
  }
  return SSL_CLIENT_HELLO_SUCCESS;
}

/* The associated alert: the last outbound alert the session sent; otherwise, when the refusal was caused by a
   peer-stated fatal alert, the peer's fatal alert description; otherwise none. */
static int sctls_srv_select_alert(sctls_srv_session *session, int peer_caused,
                                  const sctls_error_facts *facts, unsigned char *alert_out) {
  if (session->alert != NULL && session->alert->outbound_seen) {
    *alert_out = session->alert->outbound_alert;
    return 1;
  }
  if (peer_caused) {
    if (session->alert != NULL && session->alert->inbound_seen) {
      *alert_out = session->alert->inbound_alert;
      return 1;
    }
    if (facts != NULL && facts->alert) {
      *alert_out = facts->alert_code;
      return 1;
    }
  }
  return 0;
}

/* Map a non-OK client-certificate verification result to its refusal constructor: 10/9 expired or not yet
   valid, the untrusted set 18/19/20/21/24/27/28 as untrusted, and anything else as invalid. */
static unsigned sctls_srv_verify_failure_tag(long verify) {
  switch (verify) {
  case X509_V_ERR_CERT_HAS_EXPIRED:
  case X509_V_ERR_CERT_NOT_YET_VALID:
    return SCTLS_SRV_ERROR_PEER_CERTIFICATE_EXPIRED;
  case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
  case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
  case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
  case X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE:
  case X509_V_ERR_INVALID_CA:
  case X509_V_ERR_CERT_UNTRUSTED:
  case X509_V_ERR_CERT_REJECTED:
    return SCTLS_SRV_ERROR_PEER_CERTIFICATE_UNTRUSTED;
  default:
    return SCTLS_SRV_ERROR_PEER_CERTIFICATE_INVALID;
  }
}

static sctls_srv_error_info sctls_srv_classify_handshake_failure(sctls_srv_session *session,
                                                                 int ssl_error,
                                                                 const sctls_error_facts *facts,
                                                                 long verify,
                                                                 int peer_cert_present) {
  sctls_srv_error_info info = {SCTLS_SRV_ERROR_REFUSED, SCTLS_ERROR_HANDSHAKE, 0, 0};
  int peer_caused = facts->alert || (session->alert != NULL && session->alert->inbound_seen);
  int outbound_no_protocol = session->alert != NULL && session->alert->outbound_seen
                             && session->alert->outbound_alert == SSL_AD_NO_APPLICATION_PROTOCOL;
  if (facts->no_application_protocol || facts->callback_failed || outbound_no_protocol) {
    info.srv_tag = SCTLS_SRV_ERROR_NO_COMMON_ALPN;
  } else if (session->ctx->require_client_cert) {
    int missing = facts->peer_certificate_missing
                  || (!peer_cert_present && session->alert != NULL
                      && session->alert->outbound_seen
                      && session->alert->outbound_alert == SSL_AD_CERTIFICATE_REQUIRED);
    if (missing) {
      info.srv_tag = SCTLS_SRV_ERROR_PEER_CERTIFICATE_REQUIRED;
    } else if (verify != X509_V_OK) {
      info.srv_tag = sctls_srv_verify_failure_tag(verify);
    } else if (facts->certificate_verify_failed || facts->certificate_error) {
      info.srv_tag = SCTLS_SRV_ERROR_PEER_CERTIFICATE_INVALID;
    }
  }
  if (info.srv_tag == SCTLS_SRV_ERROR_REFUSED) {
    if (facts->version) {
      info.tls_tag = SCTLS_ERROR_PROTOCOL_VERSION;
    } else if (facts->unexpected_eof || (ssl_error == SSL_ERROR_SYSCALL && facts->empty)) {
      info.tls_tag = SCTLS_ERROR_TRUNCATED;
    } else {
      info.tls_tag = SCTLS_ERROR_HANDSHAKE;
    }
  }
  info.alert_seen = sctls_srv_select_alert(session, peer_caused, facts, &info.alert);
  return info;
}

static void sctls_srv_cache_failure(sctls_srv_session *session, const sctls_srv_error_info *info,
                                    int peer_alert) {
  if (!session->failure_recorded) {
    session->failure_recorded = 1;
    session->failure_peer_alert = peer_alert;
    session->failure_srv_tag = info->srv_tag;
    session->failure_tls_tag = info->tls_tag;
    session->failure_alert_seen = info->alert_seen;
    session->failure_alert = info->alert;
  }
}

static sctls_srv_error_info sctls_srv_cached_error(const sctls_srv_session *session) {
  sctls_srv_error_info info = {session->failure_srv_tag, session->failure_tls_tag,
                               session->failure_alert_seen, session->failure_alert};
  return info;
}

/*! ## Create one server context

The native entry repeats the configuration shape and text checks first (empty or NUL server paths, empty or
NUL CA path, a CA path supplied without client-certificate verification, invalid or empty ALPN entries, and an
empty ALPN list under `require`), then allocates `SSL_CTX` and sets the TLS 1.3 version bounds, verify mode,
and context options; a bounds failure is `.refused .setup none`. It then loads the certificate, the private key
and key/certificate match, the trust store only when client-certificate verification is required, and the ALPN
wire preference list, allocates the alert-state index and reference-counted wrapper, and installs the info,
ALPN-select, and ClientHello callbacks. An allocation failure is `.refused .allocation none` and can therefore
be reported before an input-load refusal; every refusal releases everything allocated on the way out. */
LEAN_EXPORT lean_object *sctls_srv_ctx_new(b_lean_obj_arg server_cert_obj,
                                           b_lean_obj_arg server_key_obj, b_lean_obj_arg ca_obj,
                                           uint8_t require_client_cert, b_lean_obj_arg alpn_obj,
                                           uint8_t alpn_policy) {
  size_t server_cert_length = lean_string_size(server_cert_obj) - 1;
  const char *server_cert_file = lean_string_cstr(server_cert_obj);
  size_t server_key_length = lean_string_size(server_key_obj) - 1;
  const char *server_key_file = lean_string_cstr(server_key_obj);
  size_t ca_length = 0;
  const char *ca_file = sctls_option_string(ca_obj, &ca_length);
  size_t alpn_csv_length = lean_string_size(alpn_obj) - 1;
  const char *alpn_csv = lean_string_cstr(alpn_obj);
  int require = require_client_cert != 0;

  SSL_CTX *ctx = NULL;
  unsigned char *alpn_wire = NULL;
  size_t alpn_wire_length = 0;
  sctls_srv_ctx *wrapper = NULL;
  unsigned srv_tag = SCTLS_SRV_ERROR_REFUSED;
  unsigned failure_tls = SCTLS_ERROR_ALLOCATION;

  ERR_clear_error();

  if (server_cert_length == 0 || sctls_bytes_have_nul(server_cert_file, server_cert_length)
      || server_key_length == 0 || sctls_bytes_have_nul(server_key_file, server_key_length)
      || (ca_file != NULL
          && (ca_length == 0 || sctls_bytes_have_nul(ca_file, ca_length) || !require))
      || alpn_policy > SCTLS_SRV_ALPN_REQUIRE
      || (alpn_policy == SCTLS_SRV_ALPN_REQUIRE && alpn_csv_length == 0)
      || !sctls_srv_alpn_csv_valid(alpn_csv, alpn_csv_length)) {
    failure_tls = SCTLS_ERROR_SETUP;
    goto fail;
  }

  ctx = SSL_CTX_new(TLS_server_method());
  if (ctx == NULL) {
    failure_tls = SCTLS_ERROR_ALLOCATION;
    goto fail;
  }
  if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1
      || SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1) {
    failure_tls = SCTLS_ERROR_SETUP;
    goto fail;
  }
  SSL_CTX_set_verify(ctx,
                     require ? (SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT)
                             : SSL_VERIFY_NONE,
                     NULL);
  SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_TICKET);
  (void)SSL_CTX_set_num_tickets(ctx, 0);
  SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
  SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

  if (SSL_CTX_use_certificate_chain_file(ctx, server_cert_file) != 1) {
    srv_tag = SCTLS_SRV_ERROR_SERVER_CERTIFICATE;
    goto fail;
  }
  if (SSL_CTX_use_PrivateKey_file(ctx, server_key_file, SSL_FILETYPE_PEM) != 1) {
    srv_tag = sctls_key_load_mismatch() ? SCTLS_SRV_ERROR_SERVER_KEY_CHECK
                                        : SCTLS_SRV_ERROR_SERVER_KEY;
    goto fail;
  }
  if (SSL_CTX_check_private_key(ctx) != 1) {
    srv_tag = SCTLS_SRV_ERROR_SERVER_KEY_CHECK;
    goto fail;
  }

  if (require) {
    unsigned trust_failure = SCTLS_ERROR_ALLOCATION;
    if (!sctls_load_trust_store(ctx, ca_file, &trust_failure)) {
      failure_tls = trust_failure;
      goto fail;
    }
  }

  switch (sctls_alpn_wire(alpn_csv, alpn_csv_length, &alpn_wire, &alpn_wire_length)) {
  case 1:
    break;
  case 0:
    failure_tls = SCTLS_ERROR_SETUP;
    goto fail;
  default:
    failure_tls = SCTLS_ERROR_ALLOCATION;
    goto fail;
  }

  if (sctls_srv_alert_index_ensure() < 0) {
    failure_tls = SCTLS_ERROR_ALLOCATION;
    goto fail;
  }

  wrapper = calloc(1, sizeof *wrapper);
  if (wrapper == NULL) {
    failure_tls = SCTLS_ERROR_ALLOCATION;
    goto fail;
  }
  wrapper->ctx = ctx;
  wrapper->alpn_wire = alpn_wire;
  wrapper->alpn_length = alpn_wire_length;
  wrapper->alpn_policy = (unsigned)alpn_policy;
  wrapper->require_client_cert = require;
  wrapper->refs = 1;

  SSL_CTX_set_info_callback(ctx, sctls_srv_info_callback);
  SSL_CTX_set_alpn_select_cb(ctx, sctls_srv_alpn_select_cb, wrapper);
  SSL_CTX_set_client_hello_cb(ctx, sctls_srv_client_hello_cb, wrapper);
  ERR_clear_error();
  return sctls_srv_io_ok(lean_box_usize((size_t)wrapper));

fail:
  free(alpn_wire);
  if (ctx != NULL) {
    SSL_CTX_free(ctx);
  }
  ERR_clear_error();
  if (srv_tag != SCTLS_SRV_ERROR_REFUSED) {
    return sctls_srv_io_direct_error(srv_tag);
  }
  return sctls_srv_io_refused(failure_tls, 0, 0);
}

/*! ## Release the caller's context reference */

LEAN_EXPORT lean_object *sctls_srv_ctx_free(size_t handle) {
  sctls_srv_ctx *ctx = (sctls_srv_ctx *)handle;
  if (ctx != NULL) {
    sctls_srv_ctx_release(ctx);
  }
  return sctls_io_unit();
}

/*! ## Create one server session

Allocates one `SSL` over two memory BIOs in the accept state, attaches the per-`SSL` alert state, and acquires
its own reference to the context wrapper. It produces no handshake byte, queues no output, and performs no I/O.
*/
LEAN_EXPORT lean_object *sctls_srv_new(size_t ctx_handle) {
  sctls_srv_ctx *ctx = (sctls_srv_ctx *)ctx_handle;
  SSL *ssl = NULL;
  sctls_srv_alert_state *alert = NULL;
  sctls_srv_session *session = NULL;
  ERR_clear_error();
  if (ctx == NULL) {
    return sctls_srv_io_refused(SCTLS_ERROR_ALLOCATION, 0, 0);
  }
  int index = sctls_srv_alert_index_ensure();
  if (index < 0) {
    return sctls_srv_io_refused(SCTLS_ERROR_ALLOCATION, 0, 0);
  }
  sctls_srv_ctx_retain(ctx);
  ssl = SSL_new(ctx->ctx);
  if (ssl == NULL) {
    goto fail;
  }
  BIO *read_bio = BIO_new(BIO_s_mem());
  BIO *write_bio = BIO_new(BIO_s_mem());
  if (read_bio == NULL || write_bio == NULL) {
    BIO_free(read_bio);
    BIO_free(write_bio);
    goto fail;
  }
  BIO_set_mem_eof_return(read_bio, -1);
  SSL_set_bio(ssl, read_bio, write_bio);
  SSL_set_accept_state(ssl);
  alert = calloc(1, sizeof *alert);
  session = calloc(1, sizeof *session);
  if (alert == NULL || session == NULL) {
    goto fail;
  }
  if (SSL_set_ex_data(ssl, index, alert) != 1) {
    goto fail;
  }
  session->ssl = ssl;
  session->ctx = ctx;
  session->alert = alert;
  session->complete = 0;
  session->failure_recorded = 0;
  session->failure_peer_alert = 0;
  session->failure_srv_tag = SCTLS_SRV_ERROR_REFUSED;
  session->failure_tls_tag = SCTLS_ERROR_RECORD;
  session->failure_alert_seen = 0;
  session->failure_alert = 0;
  ERR_clear_error();
  return sctls_srv_io_ok(lean_box_usize((size_t)session));

fail:
  if (ssl != NULL) {
    SSL_free(ssl);
  }
  free(alert);
  free(session);
  sctls_srv_ctx_release(ctx);
  ERR_clear_error();
  return sctls_srv_io_refused(SCTLS_ERROR_ALLOCATION, 0, 0);
}

/* Validate an accepted server handshake: the ALPN policy and any required client-certificate verification must
   have passed before completion is reported. */
static lean_object *sctls_srv_complete_handshake(sctls_srv_session *session) {
  sctls_srv_ctx *ctx = session->ctx;
  const unsigned char *selected = NULL;
  unsigned int selected_length = 0;
  SSL_get0_alpn_selected(session->ssl, &selected, &selected_length);
  if (ctx->alpn_policy == SCTLS_SRV_ALPN_REQUIRE) {
    if (selected_length == 0
        || !sctls_alpn_selection_valid(ctx->alpn_wire, ctx->alpn_length, selected,
                                       (size_t)selected_length)) {
      sctls_srv_error_info info = {SCTLS_SRV_ERROR_NO_COMMON_ALPN, 0, 0, 0};
      info.alert_seen = sctls_srv_select_alert(session, 0, NULL, &info.alert);
      return sctls_srv_io_error_info(&info);
    }
  } else if (selected_length > 0
             && !sctls_alpn_selection_valid(ctx->alpn_wire, ctx->alpn_length, selected,
                                            (size_t)selected_length)) {
    sctls_srv_error_info info = {SCTLS_SRV_ERROR_REFUSED, SCTLS_ERROR_HANDSHAKE, 0, 0};
    info.alert_seen = sctls_srv_select_alert(session, 0, NULL, &info.alert);
    return sctls_srv_io_error_info(&info);
  }
  if (ctx->require_client_cert) {
    X509 *peer = SSL_get1_peer_certificate(session->ssl);
    int present = peer != NULL;
    if (peer != NULL) {
      X509_free(peer);
    }
    long verify = SSL_get_verify_result(session->ssl);
    if (!present || verify != X509_V_OK) {
      sctls_srv_error_info info = {SCTLS_SRV_ERROR_REFUSED, SCTLS_ERROR_HANDSHAKE, 0, 0};
      if (!present) {
        info.srv_tag = SCTLS_SRV_ERROR_PEER_CERTIFICATE_REQUIRED;
      } else {
        info.srv_tag = sctls_srv_verify_failure_tag(verify);
      }
      info.alert_seen = sctls_srv_select_alert(session, 0, NULL, &info.alert);
      return sctls_srv_io_error_info(&info);
    }
  }
  session->complete = 1;
  ERR_clear_error();
  return sctls_srv_io_ok(sctls_box_enum(SCTLS_HANDSHAKE_COMPLETE));
}

/*! ## Advance the server handshake

Reports `complete` only after OpenSSL accepted the server handshake, the configured ALPN policy passed, and any
required client-certificate verification passed; a refusal carries the typed server error and associated alert.
A completed session reports `complete` again without producing bytes. */
LEAN_EXPORT lean_object *sctls_srv_handshake(size_t handle) {
  sctls_srv_session *session = (sctls_srv_session *)handle;
  if (session->complete) {
    return sctls_srv_io_ok(sctls_box_enum(SCTLS_HANDSHAKE_COMPLETE));
  }
  ERR_clear_error();
  int result = SSL_do_handshake(session->ssl);
  if (result == 1) {
    return sctls_srv_complete_handshake(session);
  }
  int error = SSL_get_error(session->ssl, result);
  if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_CLIENT_HELLO_CB
      || error == SSL_ERROR_WANT_X509_LOOKUP || error == SSL_ERROR_WANT_RETRY_VERIFY) {
    ERR_clear_error();
    return sctls_srv_io_ok(sctls_box_enum(SCTLS_HANDSHAKE_WANT_INPUT));
  }
  if (error == SSL_ERROR_WANT_WRITE) {
    ERR_clear_error();
    return sctls_srv_io_ok(sctls_box_enum(SCTLS_HANDSHAKE_WANT_OUTPUT));
  }
  X509 *peer = SSL_get1_peer_certificate(session->ssl);
  int peer_cert_present = peer != NULL;
  if (peer != NULL) {
    X509_free(peer);
  }
  long verify = SSL_get_verify_result(session->ssl);
  sctls_error_facts facts = sctls_read_error_facts();
  sctls_srv_error_info info = sctls_srv_classify_handshake_failure(
      session, error, &facts, verify, peer_cert_present);
  return sctls_srv_io_error_info(&info);
}

/*! ## Hand received ciphertext to the session */

LEAN_EXPORT lean_object *sctls_srv_feed(size_t handle, b_lean_obj_arg bytes) {
  sctls_srv_session *session = (sctls_srv_session *)handle;
  size_t length = lean_sarray_size(bytes);
  const unsigned char *data = lean_sarray_cptr(bytes);
  size_t offset = 0;
  BIO *read_bio = SSL_get_rbio(session->ssl);
  ERR_clear_error();
  while (offset < length) {
    size_t chunk = length - offset;
    if (chunk > SCTLS_IO_LIMIT) {
      chunk = SCTLS_IO_LIMIT;
    }
    int count = BIO_write(read_bio, data + offset, (int)chunk);
    if (count <= 0) {
      ERR_clear_error();
      return sctls_srv_io_refused(SCTLS_ERROR_ALLOCATION, 0, 0);
    }
    offset += (size_t)count;
  }
  return sctls_srv_io_unit_result();
}

/*! ## Report that the transport has ended */

LEAN_EXPORT lean_object *sctls_srv_input_eof(size_t handle) {
  sctls_srv_session *session = (sctls_srv_session *)handle;
  BIO *read_bio = SSL_get_rbio(session->ssl);
  if (read_bio != NULL) {
    BIO_set_mem_eof_return(read_bio, 0);
  }
  return sctls_io_unit();
}

/*! ## Ciphertext the session wants sent, in order */

LEAN_EXPORT lean_object *sctls_srv_take_output(size_t handle) {
  sctls_srv_session *session = (sctls_srv_session *)handle;
  BIO *write_bio = SSL_get_wbio(session->ssl);
  size_t pending = (size_t)BIO_ctrl_pending(write_bio);
  lean_object *array = lean_alloc_sarray(1, pending, pending);
  size_t written = 0;
  while (written < pending) {
    size_t chunk = pending - written;
    if (chunk > SCTLS_IO_LIMIT) {
      chunk = SCTLS_IO_LIMIT;
    }
    int count = BIO_read(write_bio, lean_sarray_cptr(array) + written, (int)chunk);
    if (count <= 0) {
      break;
    }
    written += (size_t)count;
  }
  if (written == pending) {
    return sctls_io_ok(array);
  }
  lean_object *trimmed = sctls_mk_byte_array(lean_sarray_cptr(array), written);
  lean_dec(array);
  return sctls_io_ok(trimmed);
}

/*! ## Read plaintext without blocking

A cached terminal failure from `sctls_srv_failure` is replayed before reading again. A peer `close_notify` is
the only end accepted as `eof` (ZERO_RETURN with RECEIVED_SHUTDOWN); a transport end without one is `truncated`,
and a peer fatal alert or malformed record is `record` with the associated alert. */
LEAN_EXPORT lean_object *sctls_srv_read(size_t handle, size_t size) {
  sctls_srv_session *session = (sctls_srv_session *)handle;
  if (size == 0) {
    return sctls_srv_io_ok(sctls_mk_ctor(SCTLS_READ_WANT_READ));
  }
  if (size > SCTLS_IO_LIMIT) {
    size = SCTLS_IO_LIMIT;
  }
  if (session->failure_recorded) {
    sctls_srv_error_info info = sctls_srv_cached_error(session);
    return sctls_srv_io_error_info(&info);
  }
  unsigned char *buffer = malloc(size);
  if (buffer == NULL) {
    return sctls_srv_io_refused(SCTLS_ERROR_ALLOCATION, 0, 0);
  }
  ERR_clear_error();
  int count = SSL_read(session->ssl, buffer, (int)size);
  if (count > 0) {
    lean_object *bytes = sctls_mk_byte_array(buffer, (size_t)count);
    free(buffer);
    return sctls_srv_io_ok(sctls_mk_read_data(bytes));
  }
  free(buffer);
  int error = SSL_get_error(session->ssl, count);
  if (error == SSL_ERROR_WANT_READ) {
    ERR_clear_error();
    return sctls_srv_io_ok(sctls_mk_ctor(SCTLS_READ_WANT_READ));
  }
  if (error == SSL_ERROR_WANT_WRITE) {
    ERR_clear_error();
    return sctls_srv_io_ok(sctls_mk_ctor(SCTLS_READ_WANT_WRITE));
  }
  int received_shutdown = (SSL_get_shutdown(session->ssl) & SSL_RECEIVED_SHUTDOWN) != 0;
  sctls_error_facts facts = sctls_read_error_facts();
  if (received_shutdown && (error == SSL_ERROR_ZERO_RETURN || error == SSL_ERROR_SYSCALL)) {
    return sctls_srv_io_ok(sctls_mk_ctor(SCTLS_READ_EOF));
  }
  int inbound = session->alert != NULL && session->alert->inbound_seen;
  int peer_alert = facts.alert || inbound;
  sctls_srv_error_info info = {SCTLS_SRV_ERROR_REFUSED, SCTLS_ERROR_RECORD, 0, 0};
  if (peer_alert) {
    info.tls_tag = SCTLS_ERROR_RECORD;
  } else if (facts.unexpected_eof || (error == SSL_ERROR_SYSCALL && facts.empty)) {
    info.tls_tag = SCTLS_ERROR_TRUNCATED;
  }
  info.alert_seen = sctls_srv_select_alert(session, peer_alert, &facts, &info.alert);
  sctls_srv_cache_failure(session, &info, peer_alert);
  return sctls_srv_io_error_info(&info);
}

/*! ## Observe a terminal TLS refusal without consuming input

A fatal peer alert is reported as `.refused .record` with the inbound peer alert as the associated alert, and the
classification is stored so the following read replays it. Buffered plaintext, an idle session, an orderly close,
an abrupt end, a malformed record, and a KeyUpdate report none; a non-alert terminal break is stored for replay
and read reports it. */
LEAN_EXPORT lean_object *sctls_srv_failure(size_t handle) {
  sctls_srv_session *session = (sctls_srv_session *)handle;
  if (session->failure_recorded) {
    if (session->failure_peer_alert) {
      sctls_srv_error_info info = sctls_srv_cached_error(session);
      return sctls_io_ok(sctls_srv_mk_option_error_info(&info));
    }
    return sctls_io_ok(sctls_mk_ctor(0));
  }
  ERR_clear_error();
  unsigned char byte = 0;
  int count = SSL_peek(session->ssl, &byte, 1);
  if (count > 0) {
    ERR_clear_error();
    return sctls_io_ok(sctls_mk_ctor(0));
  }
  int error = SSL_get_error(session->ssl, count);
  if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE
      || error == SSL_ERROR_WANT_CLIENT_HELLO_CB || error == SSL_ERROR_WANT_X509_LOOKUP
      || error == SSL_ERROR_WANT_RETRY_VERIFY) {
    ERR_clear_error();
    return sctls_io_ok(sctls_mk_ctor(0));
  }
  sctls_error_facts facts = sctls_read_error_facts();
  int received_shutdown = (SSL_get_shutdown(session->ssl) & SSL_RECEIVED_SHUTDOWN) != 0;
  int inbound = session->alert != NULL && session->alert->inbound_seen;
  int peer_alert = facts.alert || inbound;
  if (peer_alert) {
    unsigned char alert_code = facts.alert_code;
    if (inbound) {
      alert_code = session->alert->inbound_alert;
    }
    sctls_srv_error_info info = {SCTLS_SRV_ERROR_REFUSED, SCTLS_ERROR_RECORD, 1, alert_code};
    sctls_srv_cache_failure(session, &info, 1);
    return sctls_io_ok(sctls_srv_mk_option_error_info(&info));
  }
  if (received_shutdown && (error == SSL_ERROR_ZERO_RETURN || error == SSL_ERROR_SYSCALL)) {
    ERR_clear_error();
    return sctls_io_ok(sctls_mk_ctor(0));
  }
  sctls_srv_error_info info = {SCTLS_SRV_ERROR_REFUSED, SCTLS_ERROR_RECORD, 0, 0};
  if (facts.unexpected_eof || (error == SSL_ERROR_SYSCALL && facts.empty)) {
    info.tls_tag = SCTLS_ERROR_TRUNCATED;
  }
  info.alert_seen = sctls_srv_select_alert(session, 0, &facts, &info.alert);
  sctls_srv_cache_failure(session, &info, 0);
  return sctls_io_ok(sctls_mk_ctor(0));
}

/*! ## Encrypt from an offset */

LEAN_EXPORT lean_object *sctls_srv_write(size_t handle, b_lean_obj_arg bytes, size_t offset) {
  sctls_srv_session *session = (sctls_srv_session *)handle;
  if ((SSL_get_shutdown(session->ssl) & SSL_SENT_SHUTDOWN) != 0) {
    return sctls_srv_io_direct_error(SCTLS_SRV_ERROR_WRITE_AFTER_SHUTDOWN);
  }
  size_t length = lean_sarray_size(bytes);
  if (offset >= length) {
    return sctls_srv_io_ok(sctls_mk_write_written(0));
  }
  size_t remaining = length - offset;
  if (remaining > SCTLS_IO_LIMIT) {
    remaining = SCTLS_IO_LIMIT;
  }
  ERR_clear_error();
  int count = SSL_write(session->ssl, (const void *)(lean_sarray_cptr(bytes) + offset),
                        (int)remaining);
  if (count > 0) {
    return sctls_srv_io_ok(sctls_mk_write_written((size_t)count));
  }
  int error = SSL_get_error(session->ssl, count);
  if (error == SSL_ERROR_WANT_READ) {
    ERR_clear_error();
    return sctls_srv_io_ok(sctls_mk_ctor(SCTLS_WRITE_WANT_READ));
  }
  if (error == SSL_ERROR_WANT_WRITE) {
    ERR_clear_error();
    return sctls_srv_io_ok(sctls_mk_ctor(SCTLS_WRITE_WANT_WRITE));
  }
  sctls_error_facts facts = sctls_read_error_facts();
  if (facts.protocol_shutdown || (SSL_get_shutdown(session->ssl) & SSL_SENT_SHUTDOWN) != 0) {
    return sctls_srv_io_direct_error(SCTLS_SRV_ERROR_WRITE_AFTER_SHUTDOWN);
  }
  int inbound = session->alert != NULL && session->alert->inbound_seen;
  int peer_alert = facts.alert || inbound;
  sctls_srv_error_info info = {SCTLS_SRV_ERROR_REFUSED, SCTLS_ERROR_RECORD, 0, 0};
  info.alert_seen = sctls_srv_select_alert(session, peer_alert, &facts, &info.alert);
  return sctls_srv_io_error_info(&info);
}

/*! ## Start the shutdown */

LEAN_EXPORT lean_object *sctls_srv_shutdown(size_t handle) {
  sctls_srv_session *session = (sctls_srv_session *)handle;
  ERR_clear_error();
  int result = SSL_shutdown(session->ssl);
  if (result >= 0) {
    ERR_clear_error();
    return sctls_io_ok(sctls_box_enum(SCTLS_SHUTDOWN_QUEUED));
  }
  int error = SSL_get_error(session->ssl, result);
  if (error == SSL_ERROR_WANT_READ) {
    ERR_clear_error();
    return sctls_io_ok(sctls_box_enum(SCTLS_SHUTDOWN_WANT_READ));
  }
  if (error == SSL_ERROR_WANT_WRITE) {
    ERR_clear_error();
    return sctls_io_ok(sctls_box_enum(SCTLS_SHUTDOWN_WANT_WRITE));
  }
  ERR_clear_error();
  return sctls_io_ok(sctls_box_enum(SCTLS_SHUTDOWN_REFUSED));
}

/*! ## Report the selected ALPN protocol */

LEAN_EXPORT lean_object *sctls_srv_selected_alpn(size_t handle) {
  sctls_srv_session *session = (sctls_srv_session *)handle;
  if (!session->complete) {
    return sctls_io_ok(sctls_mk_ctor(0));
  }
  const unsigned char *protocol = NULL;
  unsigned int length = 0;
  SSL_get0_alpn_selected(session->ssl, &protocol, &length);
  if (length == 0
      || !sctls_alpn_selection_valid(session->ctx->alpn_wire, session->ctx->alpn_length, protocol,
                                     (size_t)length)) {
    return sctls_io_ok(sctls_mk_ctor(0));
  }
  lean_object *some = lean_alloc_ctor(1, 1, 0);
  lean_ctor_set(some, 0, lean_mk_string_from_bytes((const char *)protocol, (size_t)length));
  return sctls_io_ok(some);
}

/*! ## Report the verified client subject in RFC 2253 form */

LEAN_EXPORT lean_object *sctls_srv_peer_subject(size_t handle) {
  sctls_srv_session *session = (sctls_srv_session *)handle;
  if (!session->complete || !session->ctx->require_client_cert
      || SSL_get_verify_result(session->ssl) != X509_V_OK) {
    return sctls_io_ok(sctls_mk_ctor(0));
  }
  X509 *peer = SSL_get1_peer_certificate(session->ssl);
  if (peer == NULL) {
    return sctls_io_ok(sctls_mk_ctor(0));
  }
  X509_NAME *subject = X509_get_subject_name(peer);
  BIO *memory = BIO_new(BIO_s_mem());
  if (subject == NULL || memory == NULL) {
    BIO_free(memory);
    X509_free(peer);
    return sctls_io_ok(sctls_mk_ctor(0));
  }
  int printed = X509_NAME_print_ex(memory, subject, 0, XN_FLAG_RFC2253);
  if (printed < 0) {
    BIO_free(memory);
    X509_free(peer);
    return sctls_io_ok(sctls_mk_ctor(0));
  }
  char *data = NULL;
  long size = BIO_get_mem_data(memory, &data);
  if (size < 0 || data == NULL) {
    BIO_free(memory);
    X509_free(peer);
    return sctls_io_ok(sctls_mk_ctor(0));
  }
  lean_object *some = lean_alloc_ctor(1, 1, 0);
  lean_ctor_set(some, 0, lean_mk_string_from_bytes(data, (size_t)size));
  BIO_free(memory);
  X509_free(peer);
  return sctls_io_ok(some);
}

/*! ## Release the server session */

LEAN_EXPORT lean_object *sctls_srv_free(size_t handle) {
  sctls_srv_session *session = (sctls_srv_session *)handle;
  if (session != NULL) {
    if (session->ssl != NULL) {
      SSL_free(session->ssl);
    }
    free(session->alert);
    if (session->ctx != NULL) {
      sctls_srv_ctx_release(session->ctx);
    }
    free(session);
  }
  return sctls_io_unit();
}
