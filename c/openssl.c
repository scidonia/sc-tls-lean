/*
  The OpenSSL session bridge for `sc-tls`.

  This file is a buffer bridge and nothing else. Each session is one OpenSSL client object over a pair of
  memory BIOs: the caller feeds received ciphertext with `sctls_feed`, reads plaintext with `sctls_read`, and
  sends whatever `sctls_take_output` reports as the session's outbound ciphertext. No function here opens a
  socket, reads one, waits on one, or calls back into Lean. The only Lean symbols it touches are the runtime's
  value constructors, because the result of each call is a Lean value.

  Verification has no off switch. A session loads the platform's trust store, described under "The platform trust
  store" below, and, when the caller supplies one, adds the caller's certificate-authority file to that
  same store. A supplied path where no file exists names no anchor and is refused as `setup`, while a file that
  exists but cannot be read or loaded is refused as `caFile`; either refusal happens before any handshake byte is
  produced. A session requires a peer certificate,
  requires TLS 1.2 or later, and pins the configured name as the verification identity: an IP literal is compared
  as an address and is sent without SNI, and a host name is compared as a host name and also sent as SNI. A
  completed handshake is therefore the only way `sctls_handshake` reports `complete`, and a refusal is reported
  as the typed check that refused the peer rather than as a message to be parsed.

  A client identity is optional and arrives as a PEM certificate and matching PEM private key. Both paths must be
  supplied together; supplying exactly one is refused as `setup`. The certificate is loaded into the session
  context, the private key is loaded beside it, and OpenSSL's check that the key matches the certificate runs
  before any handshake byte; a failure at each step is refused as `clientCertificate`, `clientKey`, or
  `clientKeyCheck`. A session with neither path behaves as before and presents no identity. A peer that demands
  one is observed on the read path: only the TLS 1.3 `certificate_required` alert, OpenSSL reason 1116, is
  reported as `clientIdentityRequired`. The TLS 1.2 alert carries no dedicated reason and is reported as
  `handshake`.

  Post-handshake authentication is opt-in for the same per-session configuration. When the caller enables it,
  the session asks OpenSSL to advertise the TLS 1.3 `post_handshake_auth` extension before the first handshake
  call, so a TLS 1.3 peer may send a CertificateRequest after the handshake. The read path processes that request
  and answers it from the configured identity, queuing the answer as output; a session with no identity reports
  the peer's `certificate_required` alert through the same `clientIdentityRequired` mapping as the initial
  handshake. With the flag off the extension is absent, so a peer's supported post-handshake request fails on
  the peer's side before anything is sent.

  ALPN is configured per session from the caller's comma-separated list, encoded here into the wire form the
  extension carries, and that exact wire offer is retained for the life of the session. A nonempty protocol the
  peer selected is accepted only when it is valid UTF-8 and equals one complete offered protocol; any other
  selection refuses the handshake as `handshake`. `sctls_alpn_selected` reports a selection the same predicate
  accepts, and reports none when the peer selected nothing, including a peer that ignores the extension.

  The host, the optional certificate-authority path, and the ALPN list reach C-string entry points that stop at
  the first NUL, so a Lean string carrying an embedded NUL cannot be represented without truncating it. Each of
  those inputs is measured by its content length and refused as `setup` before any C-string call uses it.

  End of stream is the peer's to prove. `sctls_input_eof` reports that the transport has ended; `sctls_read`
  accepts an end only when the peer's close_notify arrived. A transport that stops mid-stream is reported as a
  truncated stream instead of an orderly close, so a cut connection cannot be presented to the caller as a clean
  end.

  A handle is not thread-safe and is not shared: one caller serializes every call on one handle, and may drive
  one direction at a time. `sctls_new` is the only producer of a handle and `sctls_free` the only place that
  releases it. Every allocation is released on every path, including every setup failure.

  ## The Lean value interface

  Results are Lean values, so the constructor tags below are part of the interface and must stay in step with the
  Lean declarations that interpret them. `Except` and `Option` use their core tags: `Except.error` is 0,
  `Except.ok` is 1; `Option.none` is 0, `Option.some` is 1. The bridge's own declarations are numbered as
  follows, and the Lean module declares them in exactly this order.

    Error                   tag   meaning
    caFile                  0     the configured certificate-authority file could not be loaded
    untrustedCa             1     the peer's chain did not verify to a trusted anchor
    hostnameMismatch        2     the peer's certificate does not name the configured host
    protocolVersion         3     the peer does not speak TLS 1.2 or later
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

A shutdown outcome reports what OpenSSL actually queued, not what the caller hoped for. A session that has not
completed its handshake refuses a shutdown, and so does one whose protocol state is in the middle of another
operation; in both cases the caller must report an abrupt end rather than a clean close. A transport that has
already lost part of a record cannot be repaired by any later alert, so no outcome here can make that stream
clean.
*/

#include <lean/lean.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509err.h>
#include <openssl/x509v3.h>
#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#if OPENSSL_VERSION_NUMBER < 0x30000000L
#error "sc-tls requires OpenSSL 3.0.0 or later"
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

/* One TLS session: its client context, its one session object, the name the session verifies, and the ALPN
   offer it sent. The offer is retained so a peer's selection can be checked against the protocols the session
   actually offered; `complete` records that the handshake finished and that check passed. */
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

- `Error` and `HandshakeStep` have only constructors without fields, so Lean represents a value as a boxed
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
} sctls_error_facts;

/* Whether one OpenSSL reason names a protocol-version refusal. The list is the version-related subset OpenSSL
   reports for a client whose minimum is TLS 1.2: a peer's alert, a version it cannot accept, or a local check. */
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
  sctls_error_facts facts = {1, 0, 0, 0, 0};
  for (unsigned long error = ERR_get_error(); error != 0; error = ERR_get_error()) {
    int reason = ERR_GET_REASON(error);
    facts.empty = 0;
    if (sctls_reason_is_version(reason)) {
      facts.version = 1;
    }
#ifdef SSL_AD_REASON_OFFSET
    /* A fatal alert the peer sent is queued as an SSL-library error whose reason is `SSL_AD_REASON_OFFSET`
       plus the alert description; close_notify (description 0) is accepted as the end of the stream instead. */
    if (ERR_GET_LIB(error) == ERR_LIB_SSL && reason > SSL_AD_REASON_OFFSET
        && reason <= SSL_AD_REASON_OFFSET + 255) {
      facts.alert = 1;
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

  /* The platform roots are the default anchor, including the distribution-bundle fallback above. A caller's file
     is added to that store, so it extends the platform roots and is the only anchor when the host has none; with
     neither, the session has nothing to verify against and is refused before the handshake instead of failing
     every peer as `untrustedCa`. */
  int defaults_loaded = sctls_load_platform_roots(ctx);
  if (defaults_loaded < 0) {
    failure = SCTLS_ERROR_ALLOCATION;
    goto fail;
  }
  if (ca_file != NULL) {
    /* Whether a file exists at the named path is a configuration question, while whether a file that does exist
       can be read is a trust-store question. Probing the path keeps those classifications apart: a path with no
       file is refused as `setup`, and only a file that is present is offered to OpenSSL, whose own refusal then
       reports `caFile`. A probe that fails for any reason other than absence found something at the path that
       cannot be reached, which is likewise `caFile`. */
    struct stat probe;
    if (stat(ca_file, &probe) != 0) {
      failure = (errno == ENOENT || errno == ENOTDIR) ? SCTLS_ERROR_SETUP : SCTLS_ERROR_CA_FILE;
      goto fail;
    }
    if (SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1) {
      failure = SCTLS_ERROR_CA_FILE;
      goto fail;
    }
  } else if (!defaults_loaded) {
    failure = SCTLS_ERROR_SETUP;
    goto fail;
  }

  /* The identity pair is loaded and checked here, before the session object exists, so a certificate it cannot
     present is refused before any handshake byte. The context owns the parsed certificate and key; the single
     cleanup path below releases them along with the context on every refusal. */
  if (cert_file != NULL) {
    if (SSL_CTX_use_certificate_chain_file(ctx, cert_file) != 1) {
      failure = SCTLS_ERROR_CLIENT_CERTIFICATE;
      goto fail;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) != 1) {
      /* The certificate is already loaded, so OpenSSL's own load path checks the key against it and reports a
         key that parses but does not match as the key-check refusal. Any other failure is the key file. */
      failure = sctls_key_load_mismatch() ? SCTLS_ERROR_CLIENT_KEY_CHECK : SCTLS_ERROR_CLIENT_KEY;
      goto fail;
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
      failure = SCTLS_ERROR_CLIENT_KEY_CHECK;
      goto fail;
    }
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

  X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
  X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
  if (sctls_host_is_address(host)) {
    if (X509_VERIFY_PARAM_set1_ip_asc(param, host) != 1) {
      failure = SCTLS_ERROR_SETUP;
      goto fail;
    }
  } else {
    if (X509_VERIFY_PARAM_set1_host(param, host, host_length) != 1) {
      failure = SCTLS_ERROR_SETUP;
      goto fail;
    }
    if (SSL_set_tlsext_host_name(ssl, host) != 1) {
      failure = SCTLS_ERROR_SETUP;
      goto fail;
    }
  }

  if (alpn_wire != NULL && SSL_set_alpn_protos(ssl, alpn_wire, (unsigned int)alpn_length) != 0) {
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
offer. This is the only place a session is released. */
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
