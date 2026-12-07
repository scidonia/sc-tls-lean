/*
  A local TLS peer for the bridge contract driver.

  This fixture is an OpenSSL server process the driver starts with credentials generated for the run. It
  binds 127.0.0.1 only, reports the address it actually bound on standard output, and then serves one
  connection in the mode the driver asks for. Every byte it sends is a real TLS record produced by
  OpenSSL; there is no relay and no second client.

  Modes:
    echo           return every plaintext byte to the client, then answer the client's close_notify with this
                   side's own close_notify through SSL_shutdown
    echo-report    echo like `echo`, then report how this one connection ended on a single standard-output
                   line: `peer: stream=<closed|truncated|timeout|write-error|record-error> received_shutdown=<0|1>`,
                   where `truncated` is a measured unexpected EOF without the client's close_notify, `timeout`
                   is a read that hit this peer's own receive timeout, `record-error` is any other failed
                   read, and `received_shutdown` is 1 only when the client's close_notify was received
    close-notify   send one plaintext message, then a close_notify through SSL_shutdown
    truncate       send one plaintext message, then end the TCP stream without a close_notify
    report-subject after a successful handshake, send the RFC 2253 subject of the client certificate this
                   peer actually observed, line-prefixed `client-subject=`, then send a close_notify
    pha-after-data read the exact `--plaintext` request bytes, compare them before requesting post-handshake
                   authentication, then report `request-hex=<hex>` and `client-subject=<subject>` and close
    pha-before-data request post-handshake authentication immediately after the handshake, report
                   `client-subject=<subject>`, then read and echo the exact `--plaintext` bytes
    pha-no-identity request post-handshake authentication immediately after the handshake from a client that
                   presents no identity; the client's own read reports the peer's refusal
    pha-status     report whether the ClientHello advertised the `post_handshake_auth` extension as
                   `extension=<present|absent>`, then report the result of
                   `SSL_verify_client_post_handshake` as `pha-result=<SSL_R_EXTENSION_NOT_RECEIVED|ok>`
                   (and `client-subject=<subject>` when the request succeeded)
    count-bytes    do no TLS at all: accept two connections, read each one's raw bytes until the client ends
                   its write side, and answer that same connection with `connection=<n> bytes=<count>`

  Arguments:
    --port <n>         port to bind, 0 for an ephemeral one
    --cert <path>      PEM certificate chain
    --key <path>       PEM private key
    --alpn <protocol>  select this protocol when the client offers it, otherwise acknowledge nothing
    --mode <mode>      echo (default), echo-report, close-notify, truncate, report-subject, count-bytes
    --plaintext <text> message the close-notify and truncate modes send
    --min-proto <ver>  minimum protocol: tls1.0, tls1.2, or tls1.3
    --max-proto <ver>  maximum protocol: tls1.0, tls1.2, or tls1.3
    --require-client-cert <ca>
                       require a client certificate issued by this PEM authority; a client that presents none
                       is refused by the handshake rather than served

  `--alpn` answers the client's ALPN extension with the client's selection callback semantics: it selects
  only from the client's list and acknowledges nothing when it finds no match.

  Diagnostics go to standard error; the driver redirects them away from its own output.
*/

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

/* How long the peer waits for the client, and for one socket operation on it. The client's own deadlines are
   shorter, so a peer that outlives them is killed by the driver. */
#define PEER_ACCEPT_TIMEOUT_MS 15000
#define PEER_SOCKET_TIMEOUT_SECONDS 15

typedef struct {
  int port;
  const char *cert;
  const char *key;
  const char *alpn;
  const char *mode;
  const char *plaintext;
  const char *require_client_cert;
  int min_version;
  int max_version;
  int have_min;
  int have_max;
} peer_options;

static void report_openssl(const char *what) {
  unsigned long error = ERR_get_error();
  if (error == 0) {
    fprintf(stderr, "peer: %s failed\n", what);
    return;
  }
  char text[256];
  ERR_error_string_n(error, text, sizeof text);
  fprintf(stderr, "peer: %s failed: %s\n", what, text);
  ERR_clear_error();
}

static int parse_version(const char *text, int *version) {
  if (strcmp(text, "tls1.0") == 0) {
    *version = TLS1_VERSION;
    return 1;
  }
  if (strcmp(text, "tls1.2") == 0) {
    *version = TLS1_2_VERSION;
    return 1;
  }
  if (strcmp(text, "tls1.3") == 0) {
    *version = TLS1_3_VERSION;
    return 1;
  }
  return 0;
}

static int parse_options(int argc, char **argv, peer_options *options) {
  memset(options, 0, sizeof *options);
  options->mode = "echo";
  options->plaintext = "peer plaintext";

  for (int i = 1; i < argc; i++) {
    const char *flag = argv[i];
    if (i + 1 >= argc) {
      fprintf(stderr, "peer: %s needs a value\n", flag);
      return 0;
    }
    const char *value = argv[++i];
    if (strcmp(flag, "--port") == 0) {
      char *end = NULL;
      long parsed = strtol(value, &end, 10);
      if (end == NULL || *end != '\0' || parsed < 0 || parsed > 65535) {
        fprintf(stderr, "peer: invalid port %s\n", value);
        return 0;
      }
      options->port = (int)parsed;
    } else if (strcmp(flag, "--cert") == 0) {
      options->cert = value;
    } else if (strcmp(flag, "--key") == 0) {
      options->key = value;
    } else if (strcmp(flag, "--alpn") == 0) {
      options->alpn = value;
    } else if (strcmp(flag, "--mode") == 0) {
      if (strcmp(value, "echo") != 0 && strcmp(value, "echo-report") != 0 &&
          strcmp(value, "close-notify") != 0 &&
          strcmp(value, "truncate") != 0 && strcmp(value, "report-subject") != 0 &&
          strcmp(value, "pha-after-data") != 0 && strcmp(value, "pha-before-data") != 0 &&
          strcmp(value, "pha-no-identity") != 0 && strcmp(value, "pha-status") != 0 &&
          strcmp(value, "count-bytes") != 0) {
        fprintf(stderr, "peer: unknown mode %s\n", value);
        return 0;
      }
      options->mode = value;
    } else if (strcmp(flag, "--require-client-cert") == 0) {
      options->require_client_cert = value;
    } else if (strcmp(flag, "--plaintext") == 0) {
      options->plaintext = value;
    } else if (strcmp(flag, "--min-proto") == 0) {
      if (!parse_version(value, &options->min_version)) {
        fprintf(stderr, "peer: unknown protocol %s\n", value);
        return 0;
      }
      options->have_min = 1;
    } else if (strcmp(flag, "--max-proto") == 0) {
      if (!parse_version(value, &options->max_version)) {
        fprintf(stderr, "peer: unknown protocol %s\n", value);
        return 0;
      }
      options->have_max = 1;
    } else {
      fprintf(stderr, "peer: unknown argument %s\n", flag);
      return 0;
    }
  }

  if (options->cert == NULL || options->key == NULL) {
    fprintf(stderr, "peer: --cert and --key are required\n");
    return 0;
  }
  return 1;
}

/* Select the requested protocol when the client offers it, and otherwise acknowledge nothing. The selection
   points into the client's list, which OpenSSL keeps alive for the handshake. */
static int select_alpn(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                       const unsigned char *in, unsigned int inlen, void *arg) {
  (void)ssl;
  const char *wanted = (const char *)arg;
  size_t wanted_length = strlen(wanted);
  unsigned int offset = 0;
  while (offset < inlen) {
    unsigned int length = in[offset];
    if (offset + 1 + length > inlen) {
      break;
    }
    if ((size_t)length == wanted_length &&
        memcmp(in + offset + 1, wanted, wanted_length) == 0) {
      *out = in + offset + 1;
      *outlen = (unsigned char)length;
      return SSL_TLSEXT_ERR_OK;
    }
    offset += 1 + length;
  }
  return SSL_TLSEXT_ERR_NOACK;
}

static void set_socket_timeout(int fd) {
  struct timeval timeout;
  timeout.tv_sec = PEER_SOCKET_TIMEOUT_SECONDS;
  timeout.tv_usec = 0;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout);
}

/* Return every plaintext byte to the client until either side ends the exchange. A client close_notify is
   answered with this side's own, so the client observes an orderly close rather than a bare stream end. */
static void serve_echo(SSL *ssl) {
  unsigned char buffer[16384];
  for (;;) {
    int count = SSL_read(ssl, buffer, (int)sizeof buffer);
    if (count <= 0) {
      if ((SSL_get_shutdown(ssl) & SSL_RECEIVED_SHUTDOWN) != 0 && SSL_shutdown(ssl) < 0) {
        report_openssl("shutdown");
      }
      ERR_clear_error();
      return;
    }
    int offset = 0;
    while (offset < count) {
      int written = SSL_write(ssl, buffer + offset, count - offset);
      if (written <= 0) {
        ERR_clear_error();
        return;
      }
      offset += written;
    }
  }
}

/* Drain the error queue below a failed read, recording the facts the classification needs. OpenSSL's queue is
   per-thread and holds only the errors of the failed call, so it is drained to the end. */
typedef struct {
  int empty;
  int unexpected_eof;
} peer_read_facts;

static peer_read_facts peer_read_error_facts(void) {
  peer_read_facts facts = {1, 0};
  for (unsigned long error = ERR_get_error(); error != 0; error = ERR_get_error()) {
    int reason = ERR_GET_REASON(error);
    facts.empty = 0;
#ifdef SSL_R_UNEXPECTED_EOF_WHILE_READING
    if (reason == SSL_R_UNEXPECTED_EOF_WHILE_READING) {
      facts.unexpected_eof = 1;
    }
#endif
  }
  return facts;
}

/* Echo like `serve_echo`, then report on standard output how this connection ended, as one structured line:
   `peer: stream=<outcome> received_shutdown=<0|1>`. The ending read is classified the way the bridge
   classifies its own: an end is `closed` only when the client proved it with a close_notify, and only a
   measured unexpected EOF is `truncated`, whether OpenSSL names it in the error queue with
   `SSL_R_UNEXPECTED_EOF_WHILE_READING` or reports the stream end as a zero-length `SSL_ERROR_SYSCALL` with
   no error text and no errno. A raised syscall or TLS error with any other evidence stays `record-error`
   rather than becoming a truncation. A read that hit this peer's own receive timeout is `timeout`, so a
   client that merely went quiet is never reported as a truncation; `write-error` is a peer-side failed echo;
   every other error is the fail-closed `record-error` rather than a truncation. `received_shutdown` is
   computed from OpenSSL's own shutdown flags after answering a received close_notify. */
static void serve_echo_report(SSL *ssl) {
  const char *stream = "record-error";
  unsigned char buffer[16384];
  for (;;) {
    errno = 0;
    int count = SSL_read(ssl, buffer, (int)sizeof buffer);
    int saved_errno = errno;
    if (count <= 0) {
      int error = SSL_get_error(ssl, count);
      int received_shutdown = (SSL_get_shutdown(ssl) & SSL_RECEIVED_SHUTDOWN) != 0;
      peer_read_facts facts = peer_read_error_facts();
      if (received_shutdown && (error == SSL_ERROR_ZERO_RETURN || error == SSL_ERROR_SYSCALL)) {
        stream = "closed";
        if (SSL_shutdown(ssl) < 0) {
          report_openssl("shutdown");
        }
      } else if (error == SSL_ERROR_SYSCALL && (saved_errno == EAGAIN || saved_errno == EWOULDBLOCK)) {
        stream = "timeout";
      } else if (facts.unexpected_eof ||
                 (error == SSL_ERROR_SYSCALL && count == 0 && saved_errno == 0 && facts.empty)) {
        stream = "truncated";
      }
      ERR_clear_error();
      break;
    }
    int offset = 0;
    while (offset < count) {
      int written = SSL_write(ssl, buffer + offset, count - offset);
      if (written <= 0) {
        ERR_clear_error();
        stream = "write-error";
        break;
      }
      offset += written;
    }
    if (offset < count) {
      break;
    }
  }
  printf("peer: stream=%s received_shutdown=%d\n", stream,
         (SSL_get_shutdown(ssl) & SSL_RECEIVED_SHUTDOWN) != 0 ? 1 : 0);
  fflush(stdout);
}

/* Send one plaintext message, then a close_notify, then consume the client's close_notify if it sends one. */
static void serve_close_notify(SSL *ssl, const char *text) {
  size_t length = strlen(text);
  if (length > 0 && SSL_write(ssl, text, (int)length) <= 0) {
    report_openssl("write");
    return;
  }
  if (SSL_shutdown(ssl) < 0) {
    report_openssl("shutdown");
    return;
  }
  unsigned char discard[256];
  while (SSL_read(ssl, discard, (int)sizeof discard) > 0) {
  }
  ERR_clear_error();
}

/* Send one plaintext message, then end the TCP stream with a FIN and no close_notify. */
static void serve_truncate(SSL *ssl, int connection, const char *text) {
  size_t length = strlen(text);
  if (length > 0 && SSL_write(ssl, text, (int)length) <= 0) {
    report_openssl("write");
    return;
  }
  if (shutdown(connection, SHUT_WR) != 0) {
    fprintf(stderr, "peer: shutdown failed: %s\n", strerror(errno));
  }
}

/* Report the RFC 2253 subject of the client certificate the handshake actually verified, as one structured
   `client-subject=<subject>` line over the established session, then close the session cleanly. The client
   reads this line through its own TLS session, so no separate file or poll is involved. */
static void serve_report_subject(SSL *ssl) {
  X509 *peer = SSL_get1_peer_certificate(ssl);
  if (peer == NULL) {
    fprintf(stderr, "peer: no client certificate was present to report\n");
    ERR_clear_error();
    return;
  }
  X509_NAME *name = X509_get_subject_name(peer);
  BIO *memory = BIO_new(BIO_s_mem());
  if (name == NULL || memory == NULL) {
    report_openssl("client subject");
    BIO_free(memory);
    X509_free(peer);
    return;
  }
  if (X509_NAME_print_ex(memory, name, 0, XN_FLAG_RFC2253) < 0) {
    report_openssl("client subject");
    BIO_free(memory);
    X509_free(peer);
    return;
  }
  char *data = NULL;
  long length = BIO_get_mem_data(memory, &data);
  if (length > 0) {
    char line[1024];
    int written = snprintf(line, sizeof line, "client-subject=%.*s\n", (int)length, data);
    if (written <= 0 || written >= (int)sizeof line) {
      fprintf(stderr, "peer: the observed client subject did not fit the report line\n");
    } else if (SSL_write(ssl, line, written) <= 0) {
      report_openssl("report write");
    }
  }
  BIO_free(memory);
  X509_free(peer);
  if (SSL_shutdown(ssl) < 0) {
    report_openssl("shutdown");
  }
}

/* Whether this mode asks the client for a post-handshake identity, so the peer enables the TLS 1.3
   `SSL_VERIFY_POST_HANDSHAKE` verify flag instead of requesting a certificate during the handshake. */
static int is_post_handshake_mode(const char *mode) {
  return strcmp(mode, "pha-after-data") == 0 || strcmp(mode, "pha-before-data") == 0 ||
         strcmp(mode, "pha-no-identity") == 0 || strcmp(mode, "pha-status") == 0;
}

/* Record whether the ClientHello carried the TLS 1.3 post_handshake_auth extension. */
static int detect_post_handshake_extension(SSL *ssl, int *alert, void *arg) {
  (void)alert;
  int *present = (int *)arg;
  const unsigned char *extension = NULL;
  size_t length = 0;
  *present = SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_post_handshake_auth, &extension, &length);
  return SSL_CLIENT_HELLO_SUCCESS;
}

/* Write one complete plaintext line over the established session. */
static int write_report_line(SSL *ssl, const char *line) {
  size_t length = strlen(line);
  if (length == 0) {
    return 1;
  }
  if (SSL_write(ssl, line, (int)length) <= 0) {
    report_openssl("report write");
    return 0;
  }
  return 1;
}

/* Write the RFC 2253 `client-subject=<subject>` line for the certificate this session verified. */
static int write_client_subject(SSL *ssl) {
  X509 *peer = SSL_get1_peer_certificate(ssl);
  if (peer == NULL) {
    fprintf(stderr, "peer: no client certificate was present to report\n");
    ERR_clear_error();
    return 0;
  }
  X509_NAME *name = X509_get_subject_name(peer);
  BIO *memory = BIO_new(BIO_s_mem());
  if (name == NULL || memory == NULL) {
    report_openssl("client subject");
    BIO_free(memory);
    X509_free(peer);
    return 0;
  }
  if (X509_NAME_print_ex(memory, name, 0, XN_FLAG_RFC2253) < 0) {
    report_openssl("client subject");
    BIO_free(memory);
    X509_free(peer);
    return 0;
  }
  char *data = NULL;
  long length = BIO_get_mem_data(memory, &data);
  int result = 0;
  if (length > 0) {
    char line[1024];
    int written = snprintf(line, sizeof line, "client-subject=%.*s\n", (int)length, data);
    if (written <= 0 || written >= (int)sizeof line) {
      fprintf(stderr, "peer: the observed client subject did not fit the report line\n");
    } else {
      result = write_report_line(ssl, line);
    }
  } else {
    fprintf(stderr, "peer: the observed client subject was empty\n");
  }
  BIO_free(memory);
  X509_free(peer);
  return result;
}

/* Write the bytes as lowercase hexadecimal, for a report that binds exact received plaintext. */
static void format_hex(const unsigned char *data, size_t length, char *out) {
  static const char digits[] = "0123456789abcdef";
  for (size_t index = 0; index < length; index++) {
    out[index * 2] = digits[data[index] >> 4];
    out[index * 2 + 1] = digits[data[index] & 0x0f];
  }
  out[length * 2] = '\0';
}

/* Read exactly `wanted` plaintext bytes; a short read ends the attempt. */
static int read_exact_plaintext(SSL *ssl, unsigned char *buffer, size_t wanted) {
  size_t total = 0;
  while (total < wanted) {
    int count = SSL_read(ssl, buffer + total, (int)(wanted - total));
    if (count <= 0) {
      ERR_clear_error();
      return 0;
    }
    total += (size_t)count;
  }
  return 1;
}

/* Echo exactly these plaintext bytes, in order. */
static int echo_exact_plaintext(SSL *ssl, const unsigned char *buffer, size_t length) {
  size_t offset = 0;
  while (offset < length) {
    int written = SSL_write(ssl, buffer + offset, (int)(length - offset));
    if (written <= 0) {
      report_openssl("echo write");
      ERR_clear_error();
      return 0;
    }
    offset += (size_t)written;
  }
  return 1;
}

/* Consume the client's post-handshake Certificate flight. OpenSSL delivers that flight to `SSL_read`, not to
   `SSL_do_handshake`, and a blocking read would then wait for application data the client has no reason to
   send. The connection is switched to nonblocking for a bounded wait: each read consumes the post-handshake
   messages that have arrived, and `poll` waits for the next record until the identity appears or the peer's
   own timeout expires. */
static int drive_post_handshake_response(SSL *ssl, int connection, int require_identity) {
  int flags = fcntl(connection, F_GETFL, 0);
  if (flags < 0 || fcntl(connection, F_SETFL, flags | O_NONBLOCK) < 0) {
    fprintf(stderr, "peer: could not make the connection nonblocking: %s\n", strerror(errno));
    return 0;
  }
  int result = 0;
  unsigned char probe = 0;
  for (int attempt = 0; attempt < 50; attempt++) {
    errno = 0;
    int count = SSL_read(ssl, &probe, 1);
    int error = count <= 0 ? SSL_get_error(ssl, count) : 0;
    int identity = SSL_get0_peer_certificate(ssl) != NULL;
    ERR_clear_error();
    if (identity) {
      result = 1;
      break;
    }
    if (count > 0) {
      /* Application data before the identity is not this control's shape; stop rather than consume more. */
      break;
    }
    if (error != SSL_ERROR_WANT_READ) {
      /* A refusal such as certificate_required is the no-identity outcome; the client observes the alert. */
      result = require_identity ? 0 : 1;
      break;
    }
    struct pollfd ready = {.fd = connection, .events = POLLIN, .revents = 0};
    if (poll(&ready, 1, 100) <= 0) {
      break;
    }
  }
  if (fcntl(connection, F_SETFL, flags) < 0) {
    fprintf(stderr, "peer: could not restore the connection flags: %s\n", strerror(errno));
    return 0;
  }
  return result;
}

/* Ask the client for a post-handshake identity and drive the resulting flight. */
static int request_post_handshake_identity(SSL *ssl, int connection) {
  if (SSL_verify_client_post_handshake(ssl) != 1) {
    report_openssl("post-handshake request");
    return 0;
  }
  if (SSL_do_handshake(ssl) != 1) {
    report_openssl("post-handshake handshake");
    return 0;
  }
  if (!drive_post_handshake_response(ssl, connection, 1)) {
    fprintf(stderr, "peer: the client's post-handshake identity did not arrive\n");
    return 0;
  }
  return 1;
}

/* S14-after-data: the request bytes arrive before the peer asks for an identity. The comparison happens
   first, so a mismatch never reaches `SSL_verify_client_post_handshake`; only the request the client actually
   sent is reported, in hexadecimal, next to the subject of the certificate the peer verified. */
static void serve_pha_after_data(SSL *ssl, int connection, const char *expected) {
  size_t wanted = strlen(expected);
  if (wanted == 0 || wanted > 2048) {
    fprintf(stderr, "peer: the expected request length is out of range\n");
    return;
  }
  unsigned char received[2048];
  if (!read_exact_plaintext(ssl, received, wanted)) {
    fprintf(stderr, "peer: the client sent fewer than %zu request bytes\n", wanted);
    return;
  }
  if (memcmp(received, expected, wanted) != 0) {
    fprintf(stderr, "peer: the client request did not match the configured expected bytes\n");
    return;
  }
  if (!request_post_handshake_identity(ssl, connection)) {
    return;
  }
  char hex[4096 + 1];
  format_hex(received, wanted, hex);
  char line[4096 + 32];
  int written = snprintf(line, sizeof line, "request-hex=%s\n", hex);
  if (written <= 0 || written >= (int)sizeof line) {
    fprintf(stderr, "peer: the request report did not fit its line\n");
    return;
  }
  if (!write_report_line(ssl, line) || !write_client_subject(ssl)) {
    return;
  }
  if (SSL_shutdown(ssl) < 0) {
    report_openssl("shutdown");
  }
}

/* S14-before-data: the identity is requested before any application byte is read. The subject is reported
   first, which also proves the client serviced the request, and then the exact expected payload is read and
   echoed before the peer closes. */
static void serve_pha_before_data(SSL *ssl, int connection, const char *expected) {
  size_t wanted = strlen(expected);
  if (wanted == 0 || wanted > 2048) {
    fprintf(stderr, "peer: the expected request length is out of range\n");
    return;
  }
  if (!request_post_handshake_identity(ssl, connection)) {
    return;
  }
  if (!write_client_subject(ssl)) {
    return;
  }
  unsigned char received[2048];
  if (!read_exact_plaintext(ssl, received, wanted)) {
    fprintf(stderr, "peer: the client sent fewer than %zu request bytes after the identity request\n", wanted);
    return;
  }
  if (memcmp(received, expected, wanted) != 0) {
    fprintf(stderr, "peer: the client request did not match the configured expected bytes\n");
    return;
  }
  if (!echo_exact_plaintext(ssl, received, wanted)) {
    return;
  }
  if (SSL_shutdown(ssl) < 0) {
    report_openssl("shutdown");
  }
}

/* S14-no-identity: request an identity from a client that has none. The peer's measured refusal reaches the
   client as the TLS 1.3 certificate_required alert; the client's own read reports it. */
static void serve_pha_no_identity(SSL *ssl, int connection) {
  if (SSL_verify_client_post_handshake(ssl) != 1) {
    report_openssl("post-handshake request");
    return;
  }
  (void)SSL_do_handshake(ssl);
  ERR_clear_error();
  /* Drive the client's empty Certificate through the read path so OpenSSL emits certificate_required. */
  (void)drive_post_handshake_response(ssl, connection, 0);
  if (SSL_shutdown(ssl) < 0) {
    report_openssl("shutdown");
  }
}

/* S14-opt-out: report the ClientHello extension observation and the exact reason the supported request API
   returned. The enabled control connects to the same detector and reports the successful request and the
   verified subject. */
static void serve_pha_status(SSL *ssl, int connection, int extension_present) {
  char line[128];
  int written = snprintf(line, sizeof line, "extension=%s\n", extension_present ? "present" : "absent");
  if (written <= 0 || written >= (int)sizeof line || !write_report_line(ssl, line)) {
    return;
  }
  if (SSL_verify_client_post_handshake(ssl) == 1) {
    if (SSL_do_handshake(ssl) != 1) {
      report_openssl("post-handshake handshake");
      ERR_clear_error();
      write_report_line(ssl, "pha-result=handshake-failed\n");
    } else if (!drive_post_handshake_response(ssl, connection, 1)) {
      write_report_line(ssl, "pha-result=identity-missing\n");
    } else {
      if (!write_report_line(ssl, "pha-result=ok\n")) {
        return;
      }
      if (!write_client_subject(ssl)) {
        return;
      }
    }
  } else {
    unsigned long error = ERR_get_error();
    int reason = ERR_GET_REASON(error);
    ERR_clear_error();
    if (reason == SSL_R_EXTENSION_NOT_RECEIVED) {
      write_report_line(ssl, "pha-result=SSL_R_EXTENSION_NOT_RECEIVED\n");
    } else {
      written = snprintf(line, sizeof line, "pha-result=unexpected-reason-%d\n", reason);
      if (written > 0 && written < (int)sizeof line) {
        write_report_line(ssl, line);
      }
    }
  }
  if (SSL_shutdown(ssl) < 0) {
    report_openssl("shutdown");
  }
}

/* Send one complete raw line over a connection, without SIGPIPE if the client has already ended its side. */
static int send_all(int connection, const char *data, size_t length) {
  size_t offset = 0;
  while (offset < length) {
    ssize_t sent = send(connection, data + offset, length - offset, MSG_NOSIGNAL);
    if (sent < 0) {
      if (errno == EINTR) {
        continue;
      }
      return 0;
    }
    offset += (size_t)sent;
  }
  return 1;
}

/* The byte-count detector: accept two connections in order, read each one's raw bytes until the client ends
   its write side, and answer that same connection with its own labelled count. No TLS is involved, so the
   count is the exact number of bytes the client put on the wire for that connection. */
static int serve_count_bytes(int listen_fd) {
  for (int connection_index = 1; connection_index <= 2; connection_index++) {
    struct pollfd ready = {.fd = listen_fd, .events = POLLIN, .revents = 0};
    int polled = poll(&ready, 1, PEER_ACCEPT_TIMEOUT_MS);
    if (polled <= 0) {
      fprintf(stderr, "peer: no client connected for connection %d\n", connection_index);
      return 0;
    }
    int connection = accept(listen_fd, NULL, NULL);
    if (connection < 0) {
      fprintf(stderr, "peer: accept failed for connection %d: %s\n", connection_index, strerror(errno));
      return 3;
    }
    set_socket_timeout(connection);

    unsigned long long total = 0;
    unsigned char buffer[4096];
    for (;;) {
      ssize_t gotten = recv(connection, buffer, sizeof buffer, 0);
      if (gotten > 0) {
        total += (unsigned long long)gotten;
        continue;
      }
      if (gotten == 0) {
        break;
      }
      if (errno == EINTR) {
        continue;
      }
      fprintf(stderr, "peer: receive failed for connection %d: %s\n", connection_index, strerror(errno));
      close(connection);
      return 4;
    }

    char line[128];
    int length = snprintf(line, sizeof line, "connection=%d bytes=%llu\n", connection_index, total);
    if (length <= 0 || length >= (int)sizeof line) {
      fprintf(stderr, "peer: the byte-count report did not fit its line\n");
    } else if (!send_all(connection, line, (size_t)length)) {
      fprintf(stderr, "peer: could not report connection %d: %s\n", connection_index, strerror(errno));
    }
    shutdown(connection, SHUT_WR);
    close(connection);
  }
  return 0;
}

int main(int argc, char **argv) {
  /* A client that ends its transport while this peer still has a record to write must surface that as a
     failed write the mode can report, not as a SIGPIPE that kills the process before its report line. */
  signal(SIGPIPE, SIG_IGN);
  peer_options options;
  if (!parse_options(argc, argv, &options)) {
    return 2;
  }
  setvbuf(stdout, NULL, _IOLBF, 0);

  int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
  if (listen_fd < 0) {
    fprintf(stderr, "peer: socket failed: %s\n", strerror(errno));
    return 3;
  }
  int reuse = 1;
  setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof reuse);

  struct sockaddr_in address;
  memset(&address, 0, sizeof address);
  address.sin_family = AF_INET;
  address.sin_port = htons((uint16_t)options.port);
  if (inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) != 1) {
    fprintf(stderr, "peer: could not encode the loopback address\n");
    close(listen_fd);
    return 3;
  }
  if (bind(listen_fd, (struct sockaddr *)&address, sizeof address) != 0) {
    fprintf(stderr, "peer: bind failed: %s\n", strerror(errno));
    close(listen_fd);
    return 3;
  }
  socklen_t address_length = sizeof address;
  if (getsockname(listen_fd, (struct sockaddr *)&address, &address_length) != 0) {
    fprintf(stderr, "peer: getsockname failed: %s\n", strerror(errno));
    close(listen_fd);
    return 3;
  }
  char host[INET_ADDRSTRLEN];
  if (inet_ntop(AF_INET, &address.sin_addr, host, sizeof host) == NULL) {
    fprintf(stderr, "peer: inet_ntop failed\n");
    close(listen_fd);
    return 3;
  }
  if (strcmp(host, "127.0.0.1") != 0) {
    fprintf(stderr, "peer: bound %s instead of loopback\n", host);
    close(listen_fd);
    return 3;
  }
  if (listen(listen_fd, 1) != 0) {
    fprintf(stderr, "peer: listen failed: %s\n", strerror(errno));
    close(listen_fd);
    return 3;
  }
  printf("peer: listening %s:%u\n", host, (unsigned)ntohs(address.sin_port));
  fflush(stdout);

  if (strcmp(options.mode, "count-bytes") == 0) {
    int counted = serve_count_bytes(listen_fd);
    close(listen_fd);
    return counted;
  }

  struct pollfd ready = {.fd = listen_fd, .events = POLLIN, .revents = 0};
  int polled = poll(&ready, 1, PEER_ACCEPT_TIMEOUT_MS);
  if (polled <= 0) {
    fprintf(stderr, "peer: no client connected\n");
    close(listen_fd);
    return 0;
  }
  int connection = accept(listen_fd, NULL, NULL);
  close(listen_fd);
  if (connection < 0) {
    fprintf(stderr, "peer: accept failed: %s\n", strerror(errno));
    return 3;
  }
  set_socket_timeout(connection);

  SSL_CTX *context = SSL_CTX_new(TLS_server_method());
  if (context == NULL) {
    report_openssl("context");
    close(connection);
    return 4;
  }
  SSL_CTX_set_options(context, SSL_OP_NO_RENEGOTIATION);
  if (options.have_min && SSL_CTX_set_min_proto_version(context, options.min_version) != 1) {
    report_openssl("minimum protocol");
    SSL_CTX_free(context);
    close(connection);
    return 4;
  }
  if (options.have_max && SSL_CTX_set_max_proto_version(context, options.max_version) != 1) {
    report_openssl("maximum protocol");
    SSL_CTX_free(context);
    close(connection);
    return 4;
  }
  /* A peer pinned to TLS 1.0 must be allowed to negotiate it at the library's lowest security level. */
  if ((options.have_min && options.min_version <= TLS1_VERSION) ||
      (options.have_max && options.max_version <= TLS1_VERSION)) {
    SSL_CTX_set_security_level(context, 0);
  }
  if (SSL_CTX_use_certificate_chain_file(context, options.cert) != 1) {
    report_openssl("certificate");
    SSL_CTX_free(context);
    close(connection);
    return 4;
  }
  if (SSL_CTX_use_PrivateKey_file(context, options.key, SSL_FILETYPE_PEM) != 1) {
    report_openssl("private key");
    SSL_CTX_free(context);
    close(connection);
    return 4;
  }
  if (SSL_CTX_check_private_key(context) != 1) {
    report_openssl("private key check");
    SSL_CTX_free(context);
    close(connection);
    return 4;
  }
  if (options.alpn != NULL) {
    SSL_CTX_set_alpn_select_cb(context, select_alpn, (void *)options.alpn);
  }
  if (options.require_client_cert != NULL) {
    if (SSL_CTX_load_verify_locations(context, options.require_client_cert, NULL) != 1) {
      report_openssl("client certificate authority");
      SSL_CTX_free(context);
      close(connection);
      return 4;
    }
    int verify_flags = SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
    if (is_post_handshake_mode(options.mode)) {
      /* The identity is requested from the established session, not during the initial handshake. */
      verify_flags |= SSL_VERIFY_POST_HANDSHAKE;
    }
    SSL_CTX_set_verify(context, verify_flags, NULL);
  }
  int post_handshake_extension_present = 0;
  if (strcmp(options.mode, "pha-status") == 0) {
    SSL_CTX_set_client_hello_cb(context, detect_post_handshake_extension,
                                &post_handshake_extension_present);
  }

  SSL *ssl = SSL_new(context);
  if (ssl == NULL) {
    report_openssl("session");
    SSL_CTX_free(context);
    close(connection);
    return 4;
  }
  if (SSL_set_fd(ssl, connection) != 1) {
    report_openssl("set fd");
    SSL_free(ssl);
    SSL_CTX_free(context);
    close(connection);
    return 4;
  }

  int accepted = SSL_accept(ssl);
  if (accepted != 1) {
    /* A client that refuses this peer ends the handshake here; that is an expected end for a refusal
       control, and the client's own result line carries the verdict. */
    int error = SSL_get_error(ssl, accepted);
    fprintf(stderr, "peer: handshake did not complete (SSL error %d)\n", error);
    ERR_clear_error();
    SSL_free(ssl);
    SSL_CTX_free(context);
    close(connection);
    return 0;
  }

  if (strcmp(options.mode, "report-subject") == 0) {
    serve_report_subject(ssl);
  } else if (strcmp(options.mode, "pha-after-data") == 0) {
    serve_pha_after_data(ssl, connection, options.plaintext);
  } else if (strcmp(options.mode, "pha-before-data") == 0) {
    serve_pha_before_data(ssl, connection, options.plaintext);
  } else if (strcmp(options.mode, "pha-no-identity") == 0) {
    serve_pha_no_identity(ssl, connection);
  } else if (strcmp(options.mode, "pha-status") == 0) {
    serve_pha_status(ssl, connection, post_handshake_extension_present);
  } else if (strcmp(options.mode, "echo") == 0) {
    serve_echo(ssl);
  } else if (strcmp(options.mode, "echo-report") == 0) {
    serve_echo_report(ssl);
  } else if (strcmp(options.mode, "close-notify") == 0) {
    serve_close_notify(ssl, options.plaintext);
  } else {
    serve_truncate(ssl, connection, options.plaintext);
  }

  /* SSL_free never sends a close_notify, so the truncate mode reaches the client as a bare stream end. */
  SSL_free(ssl);
  SSL_CTX_free(context);
  close(connection);
  return 0;
}
