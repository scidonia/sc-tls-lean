/*
  An independent OpenSSL 3.5 client peer for the server session conformance driver.

  This fixture is a separate process built against OpenSSL's public API. It connects to a server on
  loopback, drives one TLS 1.3 client connection (or raw probes), and reports its own observations as
  `key=value` lines on standard output. It shares no code with the Lean bridge and performs no TLS on
  its own behalf except the client protocol under test.

  Modes:
    handshake        complete a client handshake, verify the server, report the negotiated ALPN and
                     cipher and the verified server subject, send close_notify, and wait for the
                     server's close_notify
    echo             handshake, send the configured payload, read the same number of echoed bytes and
                     compare them byte-for-byte, then close cleanly
    send-close       handshake, send the configured payload, send close_notify, and wait for the
                     server's close_notify
    read-report      handshake, read server plaintext until the server's close_notify, report the
                     received bytes, then send close_notify
    peer-close       handshake, send the configured payload, wait for the server's close_notify, then
                     answer with close_notify
    peer-close-write handshake, send close_notify, then read server plaintext until the server's
                     close_notify
    truncate         handshake, optionally send plaintext, end the TCP stream without close_notify,
                     and observe the server's response
    keyupdate        handshake, send a TLS 1.3 KeyUpdate (not-requested or requested) optionally
                     followed by application data in the same flight, then read server plaintext until
                     the server's close_notify
    tickets          open `--connections` connections over one client context with a session cache,
                     record the NewSessionTicket count and handshake message callback controls, offer
                     the first connection's session on later connections, and report resumption
    fatal-alert      handshake, then send a client-encrypted fatal alert record built from the
                     client_application_traffic_secret_0 under the negotiated AES-128-GCM-SHA256 suite
    raw-alpn         build a real ClientHello through a memory BIO, replace its ALPN extension with
                     the selected malformed or empty encoding, send it raw, and parse the server alert
    raw-hello        send a raw malformed ClientHello (empty, short, or missing sigalgs) and parse the
                     server alert
    count-bytes      connect `--connections` times without TLS and report the number of raw bytes the
                     server wrote on each connection

  Options:
    --connect <host:port>   server address (loopback only)
    --ca <file>             trust anchor for verifying the server certificate
    --alpn <list>           comma-separated ALPN protocols to offer
    --no-alpn               omit the ALPN extension
    --client-cert <file>    client certificate to present
    --client-key <file>     client private key matching `--client-cert`
    --host <name>           server name to verify (default localhost)
    --min-version <v>       tls1.2 or tls1.3 (default tls1.3)
    --max-version <v>       tls1.2 or tls1.3 (default tls1.3)
    --cipher <suite>        TLS 1.3 cipher suite to offer
    --mode <mode>           one of the modes above (default handshake)
    --payload-hex <hex>     exact payload bytes
    --payload-pattern <n>   deterministic payload pattern: byte i = (i * 31 + 7) mod 256
    --payload-seed <n>      pattern seed 0..255 (default 0): byte i = (i * 31 + 7 + seed * 131) mod 256
    --ku-type <type>        not-requested or requested
    --ku-data-hex <hex>     application data sent in the same KeyUpdate flight
    --alert-desc <n>        fatal alert description to encrypt (fatal-alert mode, default 80)
    --raw-variant <v>       zero-length, empty-list, malformed, empty, short, or nosigalgs
    --connections <n>       connection count for count-bytes or tickets (default 1)

  Every socket operation is bounded by a socket timeout, and every report is written only after the
  corresponding observation. Usage or setup errors exit 2; expected TLS or server refusals still exit
  0 after reporting the observed alert so the runner compares the structured report.
*/

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define PEER_SOCKET_TIMEOUT_SECONDS 10

typedef struct {
  char host[64];
  int port;
  const char *ca;
  const char *alpn;
  int no_alpn;
  const char *client_cert;
  const char *client_key;
  const char *verify_host;
  int min_version;
  int max_version;
  const char *cipher;
  const char *mode;
  const char *payload_hex;
  long payload_pattern;
  long payload_seed;
  const char *ku_type;
  const char *ku_data_hex;
  int alert_desc;
  const char *raw_variant;
  int connections;
} peer_options;

static int g_alert_in;
static int g_alert_out;
static int g_ticket_messages;
static int g_new_sessions;
static int g_handshake_messages;
static int g_saw_server_hello;
static int g_saw_finished;
static int g_sent_handshake_messages;
static int g_sent_client_hello;
static char g_client_app_secret[256];
static int g_have_client_app_secret;

static void report_str(const char *key, const char *value) {
  printf("%s=%s\n", key, value == NULL ? "" : value);
  fflush(stdout);
}

static void report_int(const char *key, long value) {
  printf("%s=%ld\n", key, value);
  fflush(stdout);
}

static void report_prefixed_str(const char *prefix, const char *key, const char *value) {
  printf("%s_%s=%s\n", prefix, key, value == NULL ? "" : value);
  fflush(stdout);
}

static void report_prefixed_int(const char *prefix, const char *key, long value) {
  printf("%s_%s=%ld\n", prefix, key, value);
  fflush(stdout);
}

static const char *openssl_first_error(void) {
  unsigned long error = ERR_get_error();
  if (error == 0) {
    return "none";
  }
  static char text[256];
  ERR_error_string_n(error, text, sizeof text);
  while (ERR_get_error() != 0) {
  }
  return text;
}

static int hex_digit(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static int decode_hex(const char *text, unsigned char **out, size_t *len_out) {
  size_t length = strlen(text);
  if ((length % 2) != 0) return 0;
  unsigned char *bytes = malloc(length / 2 + 1);
  if (bytes == NULL) return 0;
  for (size_t i = 0; i < length; i += 2) {
    int high = hex_digit((unsigned char)text[i]);
    int low = hex_digit((unsigned char)text[i + 1]);
    if (high < 0 || low < 0) {
      free(bytes);
      return 0;
    }
    bytes[i / 2] = (unsigned char)((high << 4) | low);
  }
  *out = bytes;
  *len_out = length / 2;
  return 1;
}

static void encode_hex(const unsigned char *bytes, size_t length, char *out, size_t out_cap) {
  static const char digits[] = "0123456789abcdef";
  if (out_cap == 0) return;
  size_t max_bytes = (out_cap - 1) / 2;
  if (length > max_bytes) length = max_bytes;
  for (size_t i = 0; i < length; i++) {
    out[i * 2] = digits[bytes[i] >> 4];
    out[i * 2 + 1] = digits[bytes[i] & 0x0f];
  }
  out[length * 2] = '\0';
}

static int parse_version(const char *text, int *version) {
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

static int parse_connect(const char *text, char *host, size_t host_cap, int *port) {
  const char *colon = strrchr(text, ':');
  if (colon == NULL || colon == text) return 0;
  size_t host_len = (size_t)(colon - text);
  if (host_len >= host_cap) return 0;
  memcpy(host, text, host_len);
  host[host_len] = '\0';
  char *end = NULL;
  long parsed = strtol(colon + 1, &end, 10);
  if (end == NULL || *end != '\0' || parsed < 1 || parsed > 65535) return 0;
  *port = (int)parsed;
  return 1;
}

static int parse_options(int argc, char **argv, peer_options *opt) {
  memset(opt, 0, sizeof *opt);
  opt->port = 0;
  opt->verify_host = "localhost";
  opt->min_version = TLS1_3_VERSION;
  opt->max_version = TLS1_3_VERSION;
  opt->mode = "handshake";
  opt->alert_desc = 80;
  opt->connections = 1;
  int have_connect = 0;

  for (int i = 1; i < argc; i++) {
    const char *flag = argv[i];
    if (strcmp(flag, "--no-alpn") == 0) {
      opt->no_alpn = 1;
      continue;
    }
    if (i + 1 >= argc) {
      fprintf(stderr, "peer: %s needs a value\n", flag);
      return 0;
    }
    const char *value = argv[++i];
    if (strcmp(flag, "--connect") == 0) {
      if (!parse_connect(value, opt->host, sizeof opt->host, &opt->port)) {
        fprintf(stderr, "peer: invalid --connect %s\n", value);
        return 0;
      }
      have_connect = 1;
    } else if (strcmp(flag, "--ca") == 0) {
      opt->ca = value;
    } else if (strcmp(flag, "--alpn") == 0) {
      opt->alpn = value;
    } else if (strcmp(flag, "--client-cert") == 0) {
      opt->client_cert = value;
    } else if (strcmp(flag, "--client-key") == 0) {
      opt->client_key = value;
    } else if (strcmp(flag, "--host") == 0) {
      opt->verify_host = value;
    } else if (strcmp(flag, "--min-version") == 0) {
      if (!parse_version(value, &opt->min_version)) {
        fprintf(stderr, "peer: unknown version %s\n", value);
        return 0;
      }
    } else if (strcmp(flag, "--max-version") == 0) {
      if (!parse_version(value, &opt->max_version)) {
        fprintf(stderr, "peer: unknown version %s\n", value);
        return 0;
      }
    } else if (strcmp(flag, "--cipher") == 0) {
      opt->cipher = value;
    } else if (strcmp(flag, "--mode") == 0) {
      opt->mode = value;
    } else if (strcmp(flag, "--payload-hex") == 0) {
      opt->payload_hex = value;
    } else if (strcmp(flag, "--payload-pattern") == 0) {
      char *end = NULL;
      long parsed = strtol(value, &end, 10);
      if (end == NULL || *end != '\0' || parsed < 0 || parsed > 1048576) {
        fprintf(stderr, "peer: invalid --payload-pattern %s\n", value);
        return 0;
      }
      opt->payload_pattern = parsed;
    } else if (strcmp(flag, "--payload-seed") == 0) {
      char *end = NULL;
      long parsed = strtol(value, &end, 10);
      if (end == NULL || *end != '\0' || parsed < 0 || parsed > 255) {
        fprintf(stderr, "peer: invalid --payload-seed %s\n", value);
        return 0;
      }
      opt->payload_seed = parsed;
    } else if (strcmp(flag, "--ku-type") == 0) {
      opt->ku_type = value;
    } else if (strcmp(flag, "--ku-data-hex") == 0) {
      opt->ku_data_hex = value;
    } else if (strcmp(flag, "--alert-desc") == 0) {
      char *end = NULL;
      long parsed = strtol(value, &end, 10);
      if (end == NULL || *end != '\0' || parsed < 1 || parsed > 255) {
        fprintf(stderr, "peer: invalid --alert-desc %s\n", value);
        return 0;
      }
      opt->alert_desc = (int)parsed;
    } else if (strcmp(flag, "--raw-variant") == 0) {
      opt->raw_variant = value;
    } else if (strcmp(flag, "--connections") == 0) {
      char *end = NULL;
      long parsed = strtol(value, &end, 10);
      if (end == NULL || *end != '\0' || parsed < 1 || parsed > 64) {
        fprintf(stderr, "peer: invalid --connections %s\n", value);
        return 0;
      }
      opt->connections = (int)parsed;
    } else {
      fprintf(stderr, "peer: unknown argument %s\n", flag);
      return 0;
    }
  }

  if (!have_connect) {
    fprintf(stderr, "peer: --connect host:port is required\n");
    return 0;
  }
  return 1;
}

static int build_payload(const peer_options *opt, unsigned char **out, size_t *len_out) {
  if (opt->payload_pattern > 0) {
    size_t length = (size_t)opt->payload_pattern;
    unsigned char *bytes = malloc(length == 0 ? 1 : length);
    if (bytes == NULL) return 0;
    for (size_t i = 0; i < length; i++) {
      bytes[i] = (unsigned char)(((i * 31 + 7) + (size_t)opt->payload_seed * 131) & 0xff);
    }
    *out = bytes;
    *len_out = length;
    return 1;
  }
  if (opt->payload_hex != NULL && opt->payload_hex[0] != '\0') {
    return decode_hex(opt->payload_hex, out, len_out);
  }
  *out = NULL;
  *len_out = 0;
  return 1;
}

static int connect_loopback(const peer_options *opt) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    fprintf(stderr, "peer: socket failed: %s\n", strerror(errno));
    return -1;
  }
  struct timeval timeout;
  timeout.tv_sec = PEER_SOCKET_TIMEOUT_SECONDS;
  timeout.tv_usec = 0;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout);
  struct sockaddr_in address;
  memset(&address, 0, sizeof address);
  address.sin_family = AF_INET;
  address.sin_port = htons((uint16_t)opt->port);
  if (inet_pton(AF_INET, opt->host, &address.sin_addr) != 1) {
    fprintf(stderr, "peer: invalid address %s\n", opt->host);
    close(fd);
    return -1;
  }
  if (connect(fd, (struct sockaddr *)&address, sizeof address) != 0) {
    fprintf(stderr, "peer: connect to %s:%d failed: %s\n", opt->host, opt->port, strerror(errno));
    close(fd);
    return -1;
  }
  printf("event=connected\n");
  fflush(stdout);
  return fd;
}

static int send_all_raw(int fd, const unsigned char *data, size_t length) {
  size_t offset = 0;
  while (offset < length) {
    ssize_t sent = send(fd, data + offset, length - offset, 0);
    if (sent <= 0) return 0;
    offset += (size_t)sent;
  }
  return 1;
}

/* ---- OpenSSL callbacks ---- */

static void info_callback(const SSL *ssl, int where, int ret) {
  (void)ssl;
  if ((where & SSL_CB_ALERT) != 0) {
    int description = ret & 0xff;
    if ((where & SSL_CB_READ) != 0) {
      g_alert_in = description;
    } else if ((where & SSL_CB_WRITE) != 0) {
      g_alert_out = description;
    }
  }
}

static void message_callback(int write_p, int version, int content_type, const void *buf, size_t len,
                             SSL *ssl, void *arg) {
  (void)version;
  (void)ssl;
  (void)arg;
  if (content_type != SSL3_RT_HANDSHAKE || len == 0) {
    return;
  }
  const unsigned char *bytes = (const unsigned char *)buf;
  unsigned char type = bytes[0];
  if (write_p != 0) {
    g_sent_handshake_messages++;
    if (type == 1) g_sent_client_hello++;
    return;
  }
  g_handshake_messages++;
  if (type == 2) g_saw_server_hello = 1;
  if (type == 4) g_ticket_messages++;
  if (type == 20) g_saw_finished = 1;
}

static int new_session_callback(SSL *ssl, SSL_SESSION *session) {
  (void)ssl;
  (void)session;
  g_new_sessions++;
  return 0;
}

static void keylog_callback(const SSL *ssl, const char *line) {
  (void)ssl;
  const char *first = strchr(line, ' ');
  if (first == NULL) return;
  size_t label_len = (size_t)(first - line);
  if (label_len != strlen("CLIENT_TRAFFIC_SECRET_0") ||
      strncmp(line, "CLIENT_TRAFFIC_SECRET_0", label_len) != 0) {
    return;
  }
  const char *random_end = strchr(first + 1, ' ');
  if (random_end == NULL) return;
  const char *secret = random_end + 1;
  size_t secret_len = strcspn(secret, "\r\n");
  if (secret_len >= sizeof g_client_app_secret) return;
  memcpy(g_client_app_secret, secret, secret_len);
  g_client_app_secret[secret_len] = '\0';
  g_have_client_app_secret = 1;
}

static int apply_alpn_offer(SSL_CTX *ctx, const char *offer) {
  if (offer == NULL) return 1;
  unsigned char wire[1024];
  size_t used = 0;
  const char *cursor = offer;
  while (*cursor != '\0') {
    const char *comma = strchr(cursor, ',');
    size_t length = comma == NULL ? strlen(cursor) : (size_t)(comma - cursor);
    if (length == 0 || length > 255 || used + 1 + length > sizeof wire) return 0;
    wire[used++] = (unsigned char)length;
    memcpy(wire + used, cursor, length);
    used += length;
    if (comma == NULL) break;
    cursor = comma + 1;
    if (*cursor == '\0') return 0;
  }
  if (used == 0) return 1;
  return SSL_CTX_set_alpn_protos(ctx, wire, (unsigned int)used) == 0;
}

/* ---- TLS client setup and reports ---- */

static SSL_CTX *make_client_context(const peer_options *opt) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  if (ctx == NULL) {
    fprintf(stderr, "peer: SSL_CTX_new failed: %s\n", openssl_first_error());
    return NULL;
  }
  if (SSL_CTX_set_min_proto_version(ctx, opt->min_version) != 1 ||
      SSL_CTX_set_max_proto_version(ctx, opt->max_version) != 1) {
    fprintf(stderr, "peer: version setup failed: %s\n", openssl_first_error());
    SSL_CTX_free(ctx);
    return NULL;
  }
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
  if (opt->ca != NULL) {
    if (SSL_CTX_load_verify_locations(ctx, opt->ca, NULL) != 1) {
      fprintf(stderr, "peer: could not load CA %s: %s\n", opt->ca, openssl_first_error());
      SSL_CTX_free(ctx);
      return NULL;
    }
  }
  if (opt->cipher != NULL) {
    if (SSL_CTX_set_ciphersuites(ctx, opt->cipher) != 1) {
      fprintf(stderr, "peer: could not set cipher suite: %s\n", openssl_first_error());
      SSL_CTX_free(ctx);
      return NULL;
    }
  }
  if (opt->client_cert != NULL || opt->client_key != NULL) {
    if (opt->client_cert == NULL || opt->client_key == NULL) {
      fprintf(stderr, "peer: --client-cert and --client-key must be supplied together\n");
      SSL_CTX_free(ctx);
      return NULL;
    }
    if (SSL_CTX_use_certificate_chain_file(ctx, opt->client_cert) != 1) {
      fprintf(stderr, "peer: could not load client certificate %s: %s\n", opt->client_cert,
              openssl_first_error());
      SSL_CTX_free(ctx);
      return NULL;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, opt->client_key, SSL_FILETYPE_PEM) != 1) {
      fprintf(stderr, "peer: could not load client key %s: %s\n", opt->client_key,
              openssl_first_error());
      SSL_CTX_free(ctx);
      return NULL;
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
      fprintf(stderr, "peer: client certificate and key do not match: %s\n", openssl_first_error());
      SSL_CTX_free(ctx);
      return NULL;
    }
  }
  if (!opt->no_alpn && opt->alpn != NULL) {
    if (!apply_alpn_offer(ctx, opt->alpn)) {
      fprintf(stderr, "peer: invalid ALPN offer %s\n", opt->alpn);
      SSL_CTX_free(ctx);
      return NULL;
    }
  }
  SSL_CTX_set_info_callback(ctx, info_callback);
  SSL_CTX_set_msg_callback(ctx, message_callback);
  SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);
  SSL_CTX_sess_set_new_cb(ctx, new_session_callback);
  SSL_CTX_set_keylog_callback(ctx, keylog_callback);
  return ctx;
}

static SSL *new_client_ssl(SSL_CTX *ctx, const peer_options *opt, int fd) {
  SSL *ssl = SSL_new(ctx);
  if (ssl == NULL) return NULL;
  if (SSL_set_fd(ssl, fd) != 1) {
    SSL_free(ssl);
    return NULL;
  }
  SSL_set_connect_state(ssl);
  if (opt->verify_host != NULL) {
    if (SSL_set_tlsext_host_name(ssl, opt->verify_host) != 1 ||
        SSL_set1_host(ssl, opt->verify_host) != 1) {
      SSL_free(ssl);
      return NULL;
    }
  }
  return ssl;
}

static void report_subject(SSL *ssl, const char *key) {
  X509 *peer = SSL_get1_peer_certificate(ssl);
  if (peer == NULL) {
    report_str(key, "");
    return;
  }
  X509_NAME *name = X509_get_subject_name(peer);
  BIO *memory = BIO_new(BIO_s_mem());
  if (name == NULL || memory == NULL) {
    BIO_free(memory);
    X509_free(peer);
    report_str(key, "");
    return;
  }
  if (X509_NAME_print_ex(memory, name, 0, XN_FLAG_RFC2253) < 0) {
    BIO_free(memory);
    X509_free(peer);
    report_str(key, "");
    return;
  }
  char *data = NULL;
  long length = BIO_get_mem_data(memory, &data);
  char text[1024];
  text[0] = '\0';
  if (length > 0 && (size_t)length < sizeof text) {
    memcpy(text, data, (size_t)length);
    text[length] = '\0';
  }
  report_str(key, text);
  BIO_free(memory);
  X509_free(peer);
}

static void report_alpn(SSL *ssl, const char *key) {
  const unsigned char *selected = NULL;
  unsigned int selected_len = 0;
  SSL_get0_alpn_selected(ssl, &selected, &selected_len);
  char text[256];
  text[0] = '\0';
  if (selected != NULL && selected_len > 0 && selected_len < sizeof text) {
    memcpy(text, selected, selected_len);
    text[selected_len] = '\0';
  }
  report_str(key, text);
}

static int send_all_ssl(SSL *ssl, const unsigned char *data, size_t length) {
  size_t offset = 0;
  while (offset < length) {
    int written = SSL_write(ssl, data + offset, (int)(length - offset));
    if (written <= 0) {
      ERR_clear_error();
      return 0;
    }
    offset += (size_t)written;
  }
  return 1;
}

static int read_exact_ssl(SSL *ssl, unsigned char *data, size_t wanted) {
  size_t got = 0;
  while (got < wanted) {
    int count = SSL_read(ssl, data + got, (int)(wanted - got));
    if (count <= 0) {
      ERR_clear_error();
      return 0;
    }
    got += (size_t)count;
  }
  return 1;
}

/* Read server plaintext until the server's close_notify, an error, or EOF. Returns a malloc'd buffer
   through `received` and its length through `length`; `*clean` is 1 only for a received close_notify. */
static void read_server_stream(SSL *ssl, unsigned char **received, size_t *length, int *clean,
                               const char **stream_name) {
  size_t cap = 1024;
  size_t used = 0;
  unsigned char *buffer = malloc(cap);
  if (buffer == NULL) {
    *received = NULL;
    *length = 0;
    *clean = 0;
    *stream_name = "allocation-error";
    return;
  }
  int clean_close = 0;
  const char *stream = "error";
  for (;;) {
    unsigned char chunk[16384];
    errno = 0;
    int count = SSL_read(ssl, chunk, (int)sizeof chunk);
    int saved_errno = errno;
    if (count > 0) {
      if (used + (size_t)count > cap) {
        size_t next = cap * 2;
        while (next < used + (size_t)count) next *= 2;
        if (next > 1048576) next = used + (size_t)count;
        unsigned char *grown = realloc(buffer, next);
        if (grown == NULL) {
          stream = "allocation-error";
          break;
        }
        buffer = grown;
        cap = next;
      }
      memcpy(buffer + used, chunk, (size_t)count);
      used += (size_t)count;
      continue;
    }
    int error = SSL_get_error(ssl, count);
    int received_shutdown = (SSL_get_shutdown(ssl) & SSL_RECEIVED_SHUTDOWN) != 0;
    if (received_shutdown && (error == SSL_ERROR_ZERO_RETURN || error == SSL_ERROR_SYSCALL)) {
      clean_close = 1;
      stream = "closed";
    } else if (error == SSL_ERROR_SYSCALL && (saved_errno == EAGAIN || saved_errno == EWOULDBLOCK)) {
      stream = "timeout";
    } else if (error == SSL_ERROR_ZERO_RETURN) {
      stream = "closed";
    } else {
      stream = "truncated";
    }
    ERR_clear_error();
    break;
  }
  *received = buffer;
  *length = used;
  *clean = clean_close;
  *stream_name = stream;
}

static void report_received(unsigned char *received, size_t length, int clean, const char *stream,
                            const char *prefix) {
  char key[64];
  if (prefix != NULL) {
    snprintf(key, sizeof key, "%s_received_len", prefix);
    report_int(key, (long)length);
  } else {
    report_int("received_len", (long)length);
  }
  if (length <= 512) {
    char hex[1030];
    encode_hex(received, length, hex, sizeof hex);
    if (prefix != NULL) {
      snprintf(key, sizeof key, "%s_received_hex", prefix);
      report_str(key, hex);
    } else {
      report_str("received_hex", hex);
    }
  }
  if (prefix != NULL) {
    snprintf(key, sizeof key, "%s_received_shutdown", prefix);
    report_int(key, clean ? 1 : 0);
    snprintf(key, sizeof key, "%s_stream", prefix);
    report_str(key, stream);
  } else {
    report_int("received_shutdown", clean ? 1 : 0);
    report_str("stream", stream);
  }
}

static void report_handshake_common(SSL *ssl, int failed, const char *prefix) {
  if (failed) {
    if (prefix != NULL) {
      report_prefixed_str(prefix, "handshake", "failed");
      report_prefixed_int(prefix, "alert", g_alert_in);
      report_prefixed_int(prefix, "out_alert", g_alert_out);
      report_prefixed_int(prefix, "verify_result", SSL_get_verify_result(ssl));
    } else {
      report_str("handshake", "failed");
      report_int("alert", g_alert_in);
      report_int("out_alert", g_alert_out);
      report_int("verify_result", SSL_get_verify_result(ssl));
    }
    return;
  }
  if (prefix != NULL) {
    report_prefixed_str(prefix, "handshake", "complete");
    char key[64];
    snprintf(key, sizeof key, "%s_alpn", prefix);
    report_alpn(ssl, key);
    snprintf(key, sizeof key, "%s_cipher", prefix);
    report_str(key, SSL_get_cipher_name(ssl));
    snprintf(key, sizeof key, "%s_server_subject", prefix);
    report_subject(ssl, key);
    report_prefixed_int(prefix, "verify_result", SSL_get_verify_result(ssl));
    report_prefixed_int(prefix, "resumed", SSL_session_reused(ssl));
    report_prefixed_int(prefix, "tickets_msg", g_ticket_messages);
    report_prefixed_int(prefix, "tickets_session", g_new_sessions);
    report_prefixed_int(prefix, "handshake_msgs", g_handshake_messages);
    report_prefixed_int(prefix, "saw_server_hello", g_saw_server_hello);
    report_prefixed_int(prefix, "saw_finished", g_saw_finished);
  } else {
    report_str("handshake", "complete");
    report_alpn(ssl, "alpn");
    report_str("cipher", SSL_get_cipher_name(ssl));
    report_subject(ssl, "server_subject");
    report_int("verify_result", SSL_get_verify_result(ssl));
    report_int("resumed", SSL_session_reused(ssl));
    report_int("tickets_msg", g_ticket_messages);
    report_int("tickets_session", g_new_sessions);
    report_int("handshake_msgs", g_handshake_messages);
    report_int("saw_server_hello", g_saw_server_hello);
    report_int("saw_finished", g_saw_finished);
  }
}

/* ---- HKDF and the client-encrypted fatal alert record ---- */

static int hkdf_expand_label(const EVP_MD *md, const unsigned char *secret, size_t secret_len,
                             const char *label, unsigned char *out, size_t out_len) {
  unsigned char info[128];
  size_t label_text_len = strlen(label);
  size_t label_len = 6 + label_text_len;
  size_t info_len = 0;
  info[info_len++] = (unsigned char)((out_len >> 8) & 0xff);
  info[info_len++] = (unsigned char)(out_len & 0xff);
  info[info_len++] = (unsigned char)label_len;
  memcpy(info + info_len, "tls13 ", 6);
  info_len += 6;
  memcpy(info + info_len, label, label_text_len);
  info_len += label_text_len;
  info[info_len++] = 0;
  EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
  if (pctx == NULL) return 0;
  int ok = 0;
  size_t derived_len = out_len;
  if (EVP_PKEY_derive_init(pctx) == 1 &&
      EVP_PKEY_CTX_set_hkdf_mode(pctx, EVP_PKEY_HKDEF_MODE_EXPAND_ONLY) == 1 &&
      EVP_PKEY_CTX_set_hkdf_md(pctx, md) == 1 &&
      EVP_PKEY_CTX_set1_hkdf_key(pctx, secret, (int)secret_len) == 1 &&
      EVP_PKEY_CTX_add1_hkdf_info(pctx, info, (int)info_len) == 1 &&
      EVP_PKEY_derive(pctx, out, &derived_len) == 1 && derived_len == out_len) {
    ok = 1;
  }
  EVP_PKEY_CTX_free(pctx);
  return ok;
}

static int send_encrypted_fatal_alert(int fd, int description) {
  if (!g_have_client_app_secret) return 0;
  unsigned char *secret = NULL;
  size_t secret_len = 0;
  if (!decode_hex(g_client_app_secret, &secret, &secret_len)) return 0;
  int ok = 0;
  if (secret_len == 32) {
    unsigned char key[16];
    unsigned char iv[12];
    if (hkdf_expand_label(EVP_sha256(), secret, secret_len, "key", key, sizeof key) &&
        hkdf_expand_label(EVP_sha256(), secret, secret_len, "iv", iv, sizeof iv)) {
      unsigned char plaintext[3] = {2, (unsigned char)description, SSL3_RT_ALERT};
      unsigned char record[24];
      memset(record, 0, sizeof record);
      record[0] = SSL3_RT_APPLICATION_DATA;
      record[1] = 0x03;
      record[2] = 0x03;
      record[3] = 0x00;
      record[4] = 19;
      EVP_CIPHER_CTX *cipher = EVP_CIPHER_CTX_new();
      if (cipher != NULL) {
        int out_len = 0;
        int final_len = 0;
        unsigned char tag[16];
        int good = EVP_EncryptInit_ex(cipher, EVP_aes_128_gcm(), NULL, NULL, NULL) == 1 &&
                   EVP_CIPHER_CTX_ctrl(cipher, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
                   EVP_EncryptInit_ex(cipher, NULL, NULL, key, iv) == 1 &&
                   EVP_EncryptUpdate(cipher, NULL, &out_len, record, 5) == 1 &&
                   EVP_EncryptUpdate(cipher, record + 5, &out_len, plaintext, 3) == 1 &&
                   EVP_EncryptFinal_ex(cipher, record + 5 + out_len, &final_len) == 1 &&
                   EVP_CIPHER_CTX_ctrl(cipher, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
        if (good && out_len + final_len == 3) {
          memcpy(record + 8, tag, 16);
          ok = send_all_raw(fd, record, sizeof record);
        }
        EVP_CIPHER_CTX_free(cipher);
      }
    }
  }
  free(secret);
  ERR_clear_error();
  return ok;
}

/* ---- Raw ClientHello probes ---- */

static int build_client_hello(const peer_options *opt, unsigned char *out, size_t cap, size_t *len_out) {
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  if (ctx == NULL) return 0;
  int ok = 0;
  if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) == 1 &&
      SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) == 1) {
    const char *offer = opt->alpn != NULL ? opt->alpn : "h2";
    if (apply_alpn_offer(ctx, offer)) {
      SSL *ssl = SSL_new(ctx);
      if (ssl != NULL) {
        BIO *rbio = BIO_new(BIO_s_mem());
        BIO *wbio = BIO_new(BIO_s_mem());
        if (rbio != NULL && wbio != NULL) {
          BIO_set_mem_eof_return(rbio, -1);
          SSL_set_bio(ssl, rbio, wbio);
          SSL_set_connect_state(ssl);
          (void)SSL_do_handshake(ssl);
          int n = BIO_read(wbio, out, (int)cap);
          if (n > 0) {
            *len_out = (size_t)n;
            ok = 1;
          }
          SSL_free(ssl);
        } else {
          BIO_free(rbio);
          BIO_free(wbio);
          SSL_free(ssl);
        }
      }
    }
  }
  SSL_CTX_free(ctx);
  ERR_clear_error();
  return ok;
}

typedef struct {
  size_t record_len_offset;
  size_t handshake_len_offset;
  size_t extensions_len_offset;
  size_t extension_offset;
  size_t data_offset;
  size_t old_data_len;
  size_t total_len;
} client_hello_layout;

static int locate_client_hello(unsigned char *buffer, size_t length, size_t wanted_type,
                               client_hello_layout *layout) {
  if (length < 9 || buffer[0] != SSL3_RT_HANDSHAKE || buffer[5] != 1) return 0;
  size_t record_len = ((size_t)buffer[3] << 8) | buffer[4];
  if (record_len + 5 != length) return 0;
  size_t pos = 9;
  if (pos + 2 + 32 > length) return 0;
  pos += 2 + 32;
  if (pos + 1 > length) return 0;
  size_t session_len = buffer[pos];
  pos += 1 + session_len;
  if (pos + 2 > length) return 0;
  size_t cipher_len = ((size_t)buffer[pos] << 8) | buffer[pos + 1];
  pos += 2 + cipher_len;
  if (pos + 1 > length) return 0;
  size_t compression_len = buffer[pos];
  pos += 1 + compression_len;
  if (pos + 2 > length) return 0;
  size_t ext_len = ((size_t)buffer[pos] << 8) | buffer[pos + 1];
  layout->record_len_offset = 3;
  layout->handshake_len_offset = 6;
  layout->extensions_len_offset = pos;
  size_t ext_off = pos + 2;
  size_t ext_end = ext_off + ext_len;
  if (ext_end > length) return 0;
  while (ext_off + 4 <= ext_end) {
    size_t type = ((size_t)buffer[ext_off] << 8) | buffer[ext_off + 1];
    size_t data_len = ((size_t)buffer[ext_off + 2] << 8) | buffer[ext_off + 3];
    if (ext_off + 4 + data_len > ext_end) return 0;
    if (type == wanted_type) {
      layout->extension_offset = ext_off;
      layout->data_offset = ext_off + 4;
      layout->old_data_len = data_len;
      layout->total_len = length;
      return 1;
    }
    ext_off += 4 + data_len;
  }
  return 0;
}

static void fix_client_hello_lengths(unsigned char *buffer, size_t total_len,
                                     const client_hello_layout *layout) {
  size_t handshake_len = total_len - 9;
  buffer[layout->handshake_len_offset] = (unsigned char)((handshake_len >> 16) & 0xff);
  buffer[layout->handshake_len_offset + 1] = (unsigned char)((handshake_len >> 8) & 0xff);
  buffer[layout->handshake_len_offset + 2] = (unsigned char)(handshake_len & 0xff);
  size_t record_len = total_len - 5;
  buffer[layout->record_len_offset] = (unsigned char)((record_len >> 8) & 0xff);
  buffer[layout->record_len_offset + 1] = (unsigned char)(record_len & 0xff);
}

static int replace_extension_data(unsigned char *buffer, size_t cap, size_t *length,
                                  size_t type_wanted, const unsigned char *new_data, size_t new_len) {
  client_hello_layout layout;
  if (!locate_client_hello(buffer, *length, type_wanted, &layout)) return 0;
  long delta = (long)new_len - (long)layout.old_data_len;
  size_t new_total = (size_t)((long)layout.total_len + delta);
  if (new_total > cap) return 0;
  size_t tail_offset = layout.data_offset + layout.old_data_len;
  size_t tail_len = layout.total_len - tail_offset;
  memmove(buffer + layout.data_offset + new_len, buffer + tail_offset, tail_len);
  if (new_len > 0) memcpy(buffer + layout.data_offset, new_data, new_len);
  buffer[layout.extension_offset + 2] = (unsigned char)((new_len >> 8) & 0xff);
  buffer[layout.extension_offset + 3] = (unsigned char)(new_len & 0xff);
  size_t old_ext_len = ((size_t)buffer[layout.extensions_len_offset] << 8) |
                       buffer[layout.extensions_len_offset + 1];
  size_t new_ext_len = (size_t)((long)old_ext_len + delta);
  buffer[layout.extensions_len_offset] = (unsigned char)((new_ext_len >> 8) & 0xff);
  buffer[layout.extensions_len_offset + 1] = (unsigned char)(new_ext_len & 0xff);
  *length = new_total;
  layout.total_len = new_total;
  fix_client_hello_lengths(buffer, new_total, &layout);
  return 1;
}

static int remove_extension(unsigned char *buffer, size_t *length, size_t type_wanted) {
  client_hello_layout layout;
  if (!locate_client_hello(buffer, *length, type_wanted, &layout)) return 0;
  size_t old_ext_len = ((size_t)buffer[layout.extensions_len_offset] << 8) |
                       buffer[layout.extensions_len_offset + 1];
  size_t remove_len = 4 + layout.old_data_len;
  if (old_ext_len < remove_len) return 0;
  size_t tail_offset = layout.extension_offset + remove_len;
  size_t tail_len = layout.total_len - tail_offset;
  memmove(buffer + layout.extension_offset, buffer + tail_offset, tail_len);
  size_t new_ext_len = old_ext_len - remove_len;
  buffer[layout.extensions_len_offset] = (unsigned char)((new_ext_len >> 8) & 0xff);
  buffer[layout.extensions_len_offset + 1] = (unsigned char)(new_ext_len & 0xff);
  size_t new_total = layout.total_len - remove_len;
  *length = new_total;
  layout.total_len = new_total;
  fix_client_hello_lengths(buffer, new_total, &layout);
  return 1;
}

static int patch_alpn_extension(unsigned char *buffer, size_t cap, size_t *length,
                                const char *variant) {
  unsigned char data[4];
  size_t data_len = 0;
  if (strcmp(variant, "zero-length") == 0) {
    data_len = 0;
  } else if (strcmp(variant, "empty-list") == 0) {
    data[0] = 0x00;
    data[1] = 0x00;
    data_len = 2;
  } else if (strcmp(variant, "malformed") == 0) {
    data[0] = 0x00;
    data[1] = 0x01;
    data[2] = 0x00;
    data_len = 3;
  } else {
    return 0;
  }
  return replace_extension_data(buffer, cap, length, 16, data, data_len);
}

static void send_raw_probe_and_report(int fd, const unsigned char *data, size_t length) {
  report_int("raw_sent_len", (long)length);
  if (!send_all_raw(fd, data, length)) {
    report_int("alert", 0);
    report_str("stream", "send-error");
    return;
  }
  unsigned char response[512];
  size_t used = 0;
  for (;;) {
    unsigned char chunk[256];
    errno = 0;
    ssize_t got = recv(fd, chunk, sizeof chunk, 0);
    if (got > 0) {
      if (used + (size_t)got > sizeof response) got = (ssize_t)(sizeof response - used);
      if (got > 0) {
        memcpy(response + used, chunk, (size_t)got);
        used += (size_t)got;
      }
      if (used >= 5) {
        size_t record_len = ((size_t)response[3] << 8) | response[4];
        if (used >= 5 + record_len && record_len > 0) break;
      }
      continue;
    }
    if (got == 0) break;
    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
    break;
  }
  char hex[1030];
  encode_hex(response, used, hex, sizeof hex);
  report_str("raw_response_hex", hex);
  if (used >= 7 && response[0] == SSL3_RT_ALERT) {
    report_int("alert", response[6]);
    report_str("stream", "alert");
  } else if (used >= 5 && response[0] == SSL3_RT_HANDSHAKE) {
    report_int("alert", 0);
    report_str("stream", "handshake");
  } else if (used > 0) {
    report_int("alert", 0);
    report_str("stream", "other");
  } else {
    report_int("alert", 0);
    report_str("stream", "closed");
  }
}

static int run_raw_alpn(const peer_options *opt) {
  unsigned char buffer[4096];
  size_t length = 0;
  if (!build_client_hello(opt, buffer, sizeof buffer, &length)) {
    fprintf(stderr, "peer: could not build a ClientHello\n");
    return 2;
  }
  if (opt->raw_variant == NULL || !patch_alpn_extension(buffer, sizeof buffer, &length, opt->raw_variant)) {
    fprintf(stderr, "peer: unknown or absent --raw-variant for raw-alpn\n");
    return 2;
  }
  int fd = connect_loopback(opt);
  if (fd < 0) return 2;
  send_raw_probe_and_report(fd, buffer, length);
  close(fd);
  return 0;
}

static int run_raw_hello(const peer_options *opt) {
  unsigned char buffer[4096];
  size_t length = 0;
  if (opt->raw_variant != NULL && strcmp(opt->raw_variant, "empty") == 0) {
    static const unsigned char probe[] = {0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00};
    memcpy(buffer, probe, sizeof probe);
    length = sizeof probe;
  } else if (opt->raw_variant != NULL && strcmp(opt->raw_variant, "short") == 0) {
    static const unsigned char probe[] = {0x16, 0x03, 0x03, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00};
    memcpy(buffer, probe, sizeof probe);
    length = sizeof probe;
  } else if (opt->raw_variant != NULL && strcmp(opt->raw_variant, "nosigalgs") == 0) {
    if (!build_client_hello(opt, buffer, sizeof buffer, &length)) {
      fprintf(stderr, "peer: could not build a ClientHello for nosigalgs\n");
      return 2;
    }
    if (!remove_extension(buffer, &length, 13)) {
      fprintf(stderr, "peer: the generated ClientHello had no signature_algorithms extension\n");
      return 2;
    }
  } else if (opt->raw_variant != NULL && strcmp(opt->raw_variant, "truncated") == 0) {
    if (!build_client_hello(opt, buffer, sizeof buffer, &length)) {
      fprintf(stderr, "peer: could not build a ClientHello for truncated\n");
      return 2;
    }
    if (length > 24) {
      length = 24;
      buffer[3] = 0;
      buffer[4] = (unsigned char)(length - 5);
    }
  } else {
    fprintf(stderr, "peer: unknown or absent --raw-variant for raw-hello\n");
    return 2;
  }
  int fd = connect_loopback(opt);
  if (fd < 0) return 2;
  send_raw_probe_and_report(fd, buffer, length);
  close(fd);
  return 0;
}

static int run_count_bytes(const peer_options *opt) {
  for (int index = 1; index <= opt->connections; index++) {
    int fd = connect_loopback(opt);
    if (fd < 0) return 2;
    long count = 0;
    for (;;) {
      unsigned char chunk[1024];
      errno = 0;
      ssize_t got = recv(fd, chunk, sizeof chunk, 0);
      if (got > 0) {
        count += got;
        continue;
      }
      if (got == 0) break;
      if (errno == EAGAIN || errno == EWOULDBLOCK) break;
      break;
    }
    char key[64];
    snprintf(key, sizeof key, "conn%d_bytes", index);
    report_int(key, count);
    close(fd);
  }
  return 0;
}

/* ---- TLS modes ---- */

static int run_keyupdate(SSL *ssl, int fd, const peer_options *opt) {
  const char *kind = opt->ku_type != NULL ? opt->ku_type : "not-requested";
  unsigned char trigger[1];
  int trigger_ok = read_exact_ssl(ssl, trigger, 1) && trigger[0] == 'K';
  report_int("trigger_ok", trigger_ok ? 1 : 0);
  int requested = 0;
  if (strcmp(kind, "requested") == 0) {
    requested = 1;
  } else if (strcmp(kind, "not-requested") != 0) {
    fprintf(stderr, "peer: unknown --ku-type %s\n", kind);
    return 2;
  }
  if (SSL_key_update(ssl, requested ? SSL_KEY_UPDATE_REQUESTED : SSL_KEY_UPDATE_NOT_REQUESTED) != 1) {
    fprintf(stderr, "peer: SSL_key_update failed: %s\n", openssl_first_error());
    return 2;
  }
  report_str("ku_sent", requested ? "requested" : "not-requested");
  unsigned char *data = NULL;
  size_t data_len = 0;
  if (opt->ku_data_hex != NULL && opt->ku_data_hex[0] != '\0') {
    if (!decode_hex(opt->ku_data_hex, &data, &data_len)) {
      fprintf(stderr, "peer: invalid --ku-data-hex\n");
      return 2;
    }
  }
  if (data_len > 0) {
    if (!send_all_ssl(ssl, data, data_len)) {
      report_str("ku_send", "failed");
    } else {
      report_str("ku_send", "ok");
    }
  } else {
    /* OpenSSL only schedules a client KeyUpdate; flushing it advances the handshake write path. */
    int rc = SSL_do_handshake(ssl);
    if (rc != 1) {
      ERR_clear_error();
    }
    report_str("ku_send", "ok");
  }
  report_int("ku_data_len", (long)data_len);
  if (data_len <= 512) {
    char hex[1030];
    encode_hex(data, data_len, hex, sizeof hex);
    report_str("ku_data_hex", hex);
  }
  free(data);
  unsigned char *received = NULL;
  size_t received_len = 0;
  int clean = 0;
  const char *stream = "error";
  read_server_stream(ssl, &received, &received_len, &clean, &stream);
  report_received(received, received_len, clean, stream, NULL);
  free(received);
  (void)fd;
  return 0;
}

static int run_tickets(const peer_options *opt) {
  SSL_CTX *ctx = make_client_context(opt);
  if (ctx == NULL) return 2;
  SSL_SESSION *saved_session = NULL;
  int status = 0;
  for (int index = 1; index <= opt->connections; index++) {
    int fd = connect_loopback(opt);
    if (fd < 0) {
      status = 2;
      break;
    }
    g_alert_in = 0;
    g_alert_out = 0;
    g_ticket_messages = 0;
    g_new_sessions = 0;
    g_handshake_messages = 0;
    g_saw_server_hello = 0;
    g_saw_finished = 0;
    SSL *ssl = new_client_ssl(ctx, opt, fd);
    if (ssl == NULL) {
      close(fd);
      status = 2;
      break;
    }
    if (index > 1 && saved_session != NULL) {
      (void)SSL_set_session(ssl, saved_session);
    }
    int rc = SSL_connect(ssl);
    char prefix[32];
    snprintf(prefix, sizeof prefix, "conn%d", index);
    int renegotiate_result = 0;
    int renegotiate_pending = 0;
    int second_handshake = 0;
    int second_handshake_error = 0;
    if (rc == 1) {
      /* Attempt a TLS 1.2-style renegotiation after the completed TLS 1.3 handshake. The socket is
         temporarily nonblocking so a scheduled attempt cannot stall this report. */
      g_sent_handshake_messages = 0;
      g_sent_client_hello = 0;
      ERR_clear_error();
      renegotiate_result = SSL_renegotiate(ssl);
      renegotiate_pending = SSL_renegotiate_pending(ssl);
      int flags = fcntl(fd, F_GETFL, 0);
      if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
      }
      errno = 0;
      second_handshake = SSL_do_handshake(ssl);
      second_handshake_error = second_handshake <= 0 ? SSL_get_error(ssl, second_handshake) : 0;
      if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags);
      }
      renegotiate_pending = SSL_renegotiate_pending(ssl);
      ERR_clear_error();
    }
    if (rc != 1) {
      report_handshake_common(ssl, 1, prefix);
      report_prefixed_int(prefix, "received_shutdown", 0);
      report_prefixed_str(prefix, "stream", "handshake-failed");
      SSL_free(ssl);
      close(fd);
      status = 2;
      break;
    }
    /* The server closes after its handshake; reading to close_notify also processes any ticket the
       peer might have sent, so the reported ticket count covers the whole connection. */
    unsigned char *received = NULL;
    size_t received_len = 0;
    int clean = 0;
    const char *stream = "error";
    read_server_stream(ssl, &received, &received_len, &clean, &stream);
    report_handshake_common(ssl, 0, prefix);
    report_prefixed_int(prefix, "received_len", (long)received_len);
    report_prefixed_int(prefix, "received_shutdown", clean ? 1 : 0);
    report_prefixed_str(prefix, "stream", stream);
    report_prefixed_int(prefix, "renegotiate_result", renegotiate_result);
    report_prefixed_int(prefix, "renegotiate_pending", renegotiate_pending);
    report_prefixed_int(prefix, "second_handshake", second_handshake);
    report_prefixed_int(prefix, "second_handshake_error", second_handshake_error);
    report_prefixed_int(prefix, "sent_client_hello", g_sent_client_hello);
    report_prefixed_int(prefix, "sent_handshake_msgs", g_sent_handshake_messages);
    if (index == 1 && saved_session == NULL) {
      saved_session = SSL_get1_session(ssl);
    }
    if (SSL_shutdown(ssl) < 0) {
      ERR_clear_error();
    }
    free(received);
    SSL_free(ssl);
    close(fd);
  }
  SSL_SESSION_free(saved_session);
  SSL_CTX_free(ctx);
  return status;
}

static int run_tls_mode(const peer_options *opt) {
  if (strcmp(opt->mode, "tickets") == 0) {
    return run_tickets(opt);
  }
  SSL_CTX *ctx = make_client_context(opt);
  if (ctx == NULL) return 2;
  int fd = connect_loopback(opt);
  if (fd < 0) {
    SSL_CTX_free(ctx);
    return 2;
  }
  g_alert_in = 0;
  g_alert_out = 0;
  g_ticket_messages = 0;
  g_new_sessions = 0;
  g_handshake_messages = 0;
  g_saw_server_hello = 0;
  g_saw_finished = 0;
  g_have_client_app_secret = 0;
  g_client_app_secret[0] = '\0';

  SSL *ssl = new_client_ssl(ctx, opt, fd);
  if (ssl == NULL) {
    close(fd);
    SSL_CTX_free(ctx);
    fprintf(stderr, "peer: could not create SSL object\n");
    return 2;
  }
  int rc = SSL_connect(ssl);
  if (rc != 1) {
    report_handshake_common(ssl, 1, NULL);
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 0;
  }
  report_handshake_common(ssl, 0, NULL);

  unsigned char *payload = NULL;
  size_t payload_len = 0;
  if (!build_payload(opt, &payload, &payload_len)) {
    fprintf(stderr, "peer: invalid payload\n");
    SSL_free(ssl);
    close(fd);
    SSL_CTX_free(ctx);
    return 2;
  }

  int status = 0;
  if (strcmp(opt->mode, "handshake") == 0) {
    if (SSL_shutdown(ssl) < 0) ERR_clear_error();
    report_int("sent_shutdown", 1);
    unsigned char *received = NULL;
    size_t received_len = 0;
    int clean = 0;
    const char *stream = "error";
    read_server_stream(ssl, &received, &received_len, &clean, &stream);
    report_int("received_len", (long)received_len);
    report_int("received_shutdown", clean ? 1 : 0);
    report_str("stream", g_alert_in != 0 ? "alert" : stream);
    report_int("alert", g_alert_in);
    free(received);
  } else if (strcmp(opt->mode, "echo") == 0) {
    if (!send_all_ssl(ssl, payload, payload_len)) {
      report_str("echo_send", "failed");
      status = 2;
    } else {
      unsigned char *echo = malloc(payload_len == 0 ? 1 : payload_len);
      size_t got = 0;
      if (echo == NULL) {
        status = 2;
      } else {
        while (got < payload_len) {
          int count = SSL_read(ssl, echo + got, (int)(payload_len - got));
          if (count <= 0) {
            ERR_clear_error();
            break;
          }
          got += (size_t)count;
        }
        int match = got == payload_len && (payload_len == 0 || memcmp(echo, payload, payload_len) == 0);
        report_int("sent_len", (long)payload_len);
        report_int("echo_len", (long)got);
        report_int("echo_match", match ? 1 : 0);
        free(echo);
      }
    }
    if (SSL_shutdown(ssl) < 0) ERR_clear_error();
    report_int("sent_shutdown", 1);
    unsigned char *received = NULL;
    size_t received_len = 0;
    int clean = 0;
    const char *stream = "error";
    read_server_stream(ssl, &received, &received_len, &clean, &stream);
    report_int("received_len", (long)received_len);
    report_int("received_shutdown", clean ? 1 : 0);
    report_str("stream", stream);
    report_int("alert", g_alert_in);
    free(received);
  } else if (strcmp(opt->mode, "send-close") == 0) {
    unsigned char trigger[1];
    int trigger_ok = read_exact_ssl(ssl, trigger, 1) && trigger[0] == 'K';
    report_int("trigger_ok", trigger_ok ? 1 : 0);
    if (payload_len > 0 && !send_all_ssl(ssl, payload, payload_len)) {
      report_str("send", "failed");
    } else {
      report_int("sent_len", (long)payload_len);
    }
    if (SSL_shutdown(ssl) < 0) ERR_clear_error();
    report_int("sent_shutdown", 1);
    unsigned char *received = NULL;
    size_t received_len = 0;
    int clean = 0;
    const char *stream = "error";
    read_server_stream(ssl, &received, &received_len, &clean, &stream);
    report_received(received, received_len, clean, stream, NULL);
    free(received);
  } else if (strcmp(opt->mode, "read-report") == 0) {
    unsigned char *received = NULL;
    size_t received_len = 0;
    int clean = 0;
    const char *stream = "error";
    read_server_stream(ssl, &received, &received_len, &clean, &stream);
    report_received(received, received_len, clean, stream, NULL);
    free(received);
    if (SSL_shutdown(ssl) < 0) ERR_clear_error();
    report_int("sent_shutdown", 1);
  } else if (strcmp(opt->mode, "peer-close") == 0) {
    unsigned char trigger[2];
    int trigger_ok = read_exact_ssl(ssl, trigger, 2) && memcmp(trigger, "go", 2) == 0;
    report_int("trigger_ok", trigger_ok ? 1 : 0);
    if (payload_len > 0) {
      int sent = send_all_ssl(ssl, payload, payload_len) ? 1 : 0;
      report_int("sent_len", (long)payload_len);
      report_int("sent_ok", sent);
    } else {
      report_int("sent_len", 0);
    }
    unsigned char *received = NULL;
    size_t received_len = 0;
    int clean = 0;
    const char *stream = "error";
    read_server_stream(ssl, &received, &received_len, &clean, &stream);
    report_received(received, received_len, clean, stream, NULL);
    free(received);
    if (SSL_shutdown(ssl) < 0) ERR_clear_error();
    report_int("sent_shutdown", 1);
  } else if (strcmp(opt->mode, "peer-close-write") == 0) {
    if (SSL_shutdown(ssl) < 0) ERR_clear_error();
    report_int("sent_shutdown", 1);
    unsigned char *received = NULL;
    size_t received_len = 0;
    int clean = 0;
    const char *stream = "error";
    read_server_stream(ssl, &received, &received_len, &clean, &stream);
    report_received(received, received_len, clean, stream, NULL);
    free(received);
  } else if (strcmp(opt->mode, "truncate") == 0) {
    if (payload_len > 0) {
      if (send_all_ssl(ssl, payload, payload_len)) {
        report_int("sent_len", (long)payload_len);
      }
    }
    shutdown(fd, SHUT_WR);
    report_int("sent_shutdown", 0);
    unsigned char *received = NULL;
    size_t received_len = 0;
    int clean = 0;
    const char *stream = "error";
    read_server_stream(ssl, &received, &received_len, &clean, &stream);
    report_int("received_len", (long)received_len);
    report_int("received_shutdown", clean ? 1 : 0);
    report_str("stream", "abrupt");
    free(received);
  } else if (strcmp(opt->mode, "keyupdate") == 0) {
    status = run_keyupdate(ssl, fd, opt);
  } else if (strcmp(opt->mode, "fatal-alert") == 0) {
    unsigned char trigger[1];
    int trigger_ok = read_exact_ssl(ssl, trigger, 1) && trigger[0] == 'K';
    report_int("trigger_ok", trigger_ok ? 1 : 0);
    int sent = send_encrypted_fatal_alert(fd, opt->alert_desc);
    report_int("alert_sent", sent ? opt->alert_desc : 0);
    report_int("alert_record_sent", sent ? 24 : 0);
  } else {
    fprintf(stderr, "peer: unknown mode %s\n", opt->mode);
    status = 2;
  }

  free(payload);
  SSL_free(ssl);
  close(fd);
  SSL_CTX_free(ctx);
  return status;
}

int main(int argc, char **argv) {
  peer_options opt;
  if (!parse_options(argc, argv, &opt)) {
    return 2;
  }
  if (strcmp(opt.mode, "count-bytes") == 0) {
    return run_count_bytes(&opt);
  }
  if (strcmp(opt.mode, "raw-alpn") == 0) {
    return run_raw_alpn(&opt);
  }
  if (strcmp(opt.mode, "raw-hello") == 0) {
    return run_raw_hello(&opt);
  }
  return run_tls_mode(&opt);
}
