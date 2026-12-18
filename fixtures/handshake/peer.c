/*
  An independent OpenSSL 3.5 QUIC-TLS peer fixture for the record-free handshake contract driver.

  This fixture is a separate process built on OpenSSL's `SSL_set_quic_tls_cbs` interface, sharing no code with
  the Lean bridge. It moves TLS handshake-message bytes (not TLS records) over a loopback TCP connection using a
  small test-only transport framing:

    byte 0        kind: 'M' handshake-message bytes, 'F' end of the client's turn, 'W' end of this peer's
                  turn, 'R' one report `key=value` line, 'I' client request for a post-handshake injection
    byte 1        TLS phase for 'M' (0 plaintext, 1 early, 2 handshake, 3 application), else 0
    bytes 2..5    big-endian payload length
    bytes 6..     payload

  A connection reads the other endpoint's frames, feeding 'M' payloads into its per-phase input queues; on 'F' it
  drives `SSL_do_handshake`, sends every queued outbound message as 'M' frames tagged with the TLS phase derived
  from OpenSSL's protection level, sends its report lines as 'R' frames, and ends the turn with 'W'. An 'I' frame
  asks the peer to emit raw application-phase post-handshake messages (NewSessionTicket, KeyUpdate, or both
  concatenated) for the driver to feed through the public session.

  The server role is the default. `--mode client` is an independent QUIC-TLS client that the driver's server-role
  session exchanges handshake messages with; it can present a client certificate, verify the server certificate,
  offer ALPN protocols, configure cipher suites, keylog the traffic secrets, and carry an extension-0x39 payload.
  `--mode reference-client` is an independent QUIC-TLS client used to capture an outbound alert code, and
  `--mode reference-server` is an independent QUIC-TLS server that prints the outbound alert code it produced for
  a client configuration.

  Every observation the driver compares is reported over the same connection as `key=value` lines: parsed
  ClientHello cipher suites, ALPN offers, extension 0x39 presence and payload, extension 35/41/45 presence,
  parsed message streams with phases and lengths, the peer's own encrypted-extensions 0x39 payload, the
  negotiated cipher and ALPN selection, the verified client-certificate subject, and any captured outbound alert.

  No public network is used: the server binds 127.0.0.1 only, and the reference client connects to 127.0.0.1.
*/

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <openssl/bio.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define PEER_ACCEPT_TIMEOUT_MS 15000
#define PEER_SOCKET_TIMEOUT_SECONDS 15
#define MAX_MSG_LOG 128
#define MAX_CH_ALPN 16

#define FRAME_M 'M'
#define FRAME_F 'F'
#define FRAME_W 'W'
#define FRAME_R 'R'
#define FRAME_I 'I'

#define ROLE_SERVER 0
#define ROLE_CLIENT 1

typedef struct {
  int port;
  const char *mode; /* server (default), reference-client */
  const char *cert;
  const char *key;
  const char *require_client_cert;
  const char *ca;
  const char *alpn;
  const char *alpn_force;
  const char *alpn_offer;
  const char *client_alpn;
  const char *ciphers;
  const char *ext_payload_hex;
  const char *keylog_path;
  const char *host;
  int connect_port;
  int has_connect_port;
  int fake_tls12;
  int strip_ext39;
  size_t out_chunk;
  FILE *keylog;
  unsigned char *ext_payload;
  size_t ext_payload_len;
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

static int hex_digit_value(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static unsigned char *decode_hex(const char *text, size_t *len_out) {
  size_t len = strlen(text);
  if ((len % 2) != 0) {
    return NULL;
  }
  unsigned char *bytes = malloc(len / 2 + 1);
  if (bytes == NULL) {
    return NULL;
  }
  for (size_t i = 0; i < len / 2; i++) {
    int high = hex_digit_value((unsigned char)text[2 * i]);
    int low = hex_digit_value((unsigned char)text[2 * i + 1]);
    if (high < 0 || low < 0) {
      free(bytes);
      return NULL;
    }
    bytes[i] = (unsigned char)((high << 4) | low);
  }
  *len_out = len / 2;
  return bytes;
}

static char *hex_string(const unsigned char *data, size_t len) {
  static const char digits[] = "0123456789abcdef";
  char *out = malloc(len * 2 + 1);
  if (out == NULL) {
    return NULL;
  }
  for (size_t i = 0; i < len; i++) {
    out[2 * i] = digits[(data[i] >> 4) & 0x0f];
    out[2 * i + 1] = digits[data[i] & 0x0f];
  }
  out[len * 2] = '\0';
  return out;
}

static int parse_options(int argc, char **argv, peer_options *options) {
  memset(options, 0, sizeof *options);
  options->mode = "server";
  options->client_alpn = "h2";

  for (int i = 1; i < argc; i++) {
    const char *flag = argv[i];
    if (strcmp(flag, "--fake-tls12") == 0) {
      options->fake_tls12 = 1;
      continue;
    }
    if (strcmp(flag, "--strip-ext39") == 0) {
      options->strip_ext39 = 1;
      continue;
    }
    if (strcmp(flag, "--require-client-cert") == 0) {
      if (i + 1 >= argc) {
        fprintf(stderr, "peer: %s needs a value\n", flag);
        return 0;
      }
      options->require_client_cert = argv[++i];
      continue;
    }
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
    } else if (strcmp(flag, "--mode") == 0) {
      if (strcmp(value, "server") != 0 && strcmp(value, "client") != 0 &&
          strcmp(value, "reference-client") != 0 && strcmp(value, "reference-server") != 0) {
        fprintf(stderr, "peer: unknown mode %s\n", value);
        return 0;
      }
      options->mode = value;
    } else if (strcmp(flag, "--cert") == 0) {
      options->cert = value;
    } else if (strcmp(flag, "--key") == 0) {
      options->key = value;
    } else if (strcmp(flag, "--ca") == 0) {
      options->ca = value;
    } else if (strcmp(flag, "--alpn") == 0) {
      options->alpn = value;
    } else if (strcmp(flag, "--alpn-force") == 0) {
      options->alpn_force = value;
    } else if (strcmp(flag, "--client-alpn") == 0) {
      options->client_alpn = value;
    } else if (strcmp(flag, "--alpn-offer") == 0) {
      options->alpn_offer = value;
    } else if (strcmp(flag, "--ciphers") == 0) {
      options->ciphers = value;
    } else if (strcmp(flag, "--ext-payload") == 0) {
      options->ext_payload_hex = value;
    } else if (strcmp(flag, "--keylog") == 0) {
      options->keylog_path = value;
    } else if (strcmp(flag, "--host") == 0) {
      options->host = value;
    } else if (strcmp(flag, "--connect-port") == 0) {
      char *end = NULL;
      long parsed = strtol(value, &end, 10);
      if (end == NULL || *end != '\0' || parsed < 1 || parsed > 65535) {
        fprintf(stderr, "peer: invalid connect port %s\n", value);
        return 0;
      }
      options->connect_port = (int)parsed;
      options->has_connect_port = 1;
    } else if (strcmp(flag, "--out-chunk") == 0) {
      char *end = NULL;
      long parsed = strtol(value, &end, 10);
      if (end == NULL || *end != '\0' || parsed < 0 || parsed > 65536) {
        fprintf(stderr, "peer: invalid chunk size %s\n", value);
        return 0;
      }
      options->out_chunk = (size_t)parsed;
    } else {
      fprintf(stderr, "peer: unknown argument %s\n", flag);
      return 0;
    }
  }

  if (options->ext_payload_hex != NULL) {
    options->ext_payload = decode_hex(options->ext_payload_hex, &options->ext_payload_len);
    if (options->ext_payload == NULL) {
      fprintf(stderr, "peer: invalid extension payload hex\n");
      return 0;
    }
  }
  if (options->keylog_path != NULL) {
    options->keylog = fopen(options->keylog_path, "w");
    if (options->keylog == NULL) {
      fprintf(stderr, "peer: cannot open keylog %s: %s\n", options->keylog_path, strerror(errno));
      return 0;
    }
  }
  if (strcmp(options->mode, "server") == 0 || strcmp(options->mode, "reference-server") == 0) {
    if (options->cert == NULL || options->key == NULL) {
      fprintf(stderr, "peer: --cert and --key are required\n");
      return 0;
    }
  } else if (strcmp(options->mode, "client") == 0) {
    if (options->ca == NULL) {
      fprintf(stderr, "peer: --ca is required for client mode\n");
      return 0;
    }
    if ((options->cert == NULL) != (options->key == NULL)) {
      fprintf(stderr, "peer: --cert and --key must be supplied together\n");
      return 0;
    }
    if (options->host == NULL) {
      options->host = "localhost";
    }
    if (options->alpn_offer == NULL) {
      options->alpn_offer = "h2";
    }
  } else {
    if (!options->has_connect_port) {
      fprintf(stderr, "peer: --connect-port is required for reference-client\n");
      return 0;
    }
    if (options->host == NULL) {
      options->host = "localhost";
    }
    if ((options->cert == NULL) != (options->key == NULL)) {
      fprintf(stderr, "peer: --cert and --key must be supplied together\n");
      return 0;
    }
  }
  return 1;
}

/* ---- Socket framing ---- */

static int send_all_bytes(int fd, const unsigned char *data, size_t len) {
  size_t sent = 0;
  while (sent < len) {
    ssize_t written = send(fd, data + sent, len - sent, 0);
    if (written < 0) {
      if (errno == EINTR) continue;
      return 0;
    }
    if (written == 0) return 0;
    sent += (size_t)written;
  }
  return 1;
}

static int send_frame(int fd, unsigned char kind, unsigned char phase, const unsigned char *data, size_t len) {
  unsigned char header[6];
  header[0] = kind;
  header[1] = phase;
  header[2] = (unsigned char)((len >> 24) & 0xff);
  header[3] = (unsigned char)((len >> 16) & 0xff);
  header[4] = (unsigned char)((len >> 8) & 0xff);
  header[5] = (unsigned char)(len & 0xff);
  if (!send_all_bytes(fd, header, sizeof header)) return 0;
  if (len > 0 && !send_all_bytes(fd, data, len)) return 0;
  return 1;
}

/* 1 a frame, 0 end of stream, -1 error. The payload is malloc'd when len > 0. */
static int recv_frame(int fd, unsigned char *kind, unsigned char *phase, unsigned char **payload,
                      size_t *len_out) {
  *payload = NULL;
  *len_out = 0;
  unsigned char header[6];
  size_t got = 0;
  while (got < sizeof header) {
    ssize_t count = recv(fd, header + got, sizeof header - got, 0);
    if (count < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (count == 0) {
      return got == 0 ? 0 : -1;
    }
    got += (size_t)count;
  }
  *kind = header[0];
  *phase = header[1];
  size_t len = ((size_t)header[2] << 24) | ((size_t)header[3] << 16) | ((size_t)header[4] << 8) |
               (size_t)header[5];
  unsigned char *data = len > 0 ? malloc(len) : NULL;
  if (len > 0 && data == NULL) return -1;
  got = 0;
  while (got < len) {
    ssize_t count = recv(fd, data + got, len - got, 0);
    if (count < 0) {
      if (errno == EINTR) continue;
      free(data);
      return -1;
    }
    if (count == 0) {
      free(data);
      return -1;
    }
    got += (size_t)count;
  }
  *payload = data;
  *len_out = len;
  return 1;
}

/* ---- Handshake session state ---- */

typedef struct hs_buf {
  unsigned char *data;
  size_t len;
  struct hs_buf *next;
} hs_buf;

typedef struct hs_chunk {
  unsigned char phase;
  unsigned char *data;
  size_t len;
  struct hs_chunk *next;
} hs_chunk;

typedef struct {
  unsigned char *buf;
  size_t len;
  size_t cap;
  int broken;
} msg_parser;

typedef struct {
  unsigned char phase;
  unsigned char type;
  uint32_t length;
} msg_record;

typedef struct {
  unsigned char *data;
  size_t len;
  size_t cap;
} raw_buf;

typedef struct {
  const peer_options *opt;
  int fd;
  int role;
  SSL *ssl;
  SSL_CTX *ctx;
  unsigned char read_phase;
  unsigned char write_phase;
  int provided_phase;
  hs_buf *in_head[4];
  hs_buf *in_tail[4];
  hs_chunk *out_head;
  hs_chunk *out_tail;
  int alert_seen;
  unsigned char last_alert;
  int peer_ext_present;
  unsigned char *peer_ext_data;
  size_t peer_ext_len;
  int complete;
  int failed;
  int fake_tls12;
  int rx_parse_broken;
  int tx_parse_broken;
  msg_parser rx_parse[4];
  msg_parser tx_parse[4];
  msg_record rx_log[MAX_MSG_LOG];
  int rx_count;
  msg_record tx_log[MAX_MSG_LOG];
  int tx_count;
  raw_buf raw_in[4];
  int ch_parsed;
  int ch_parse_ok;
  unsigned int ch_ciphers[64];
  int ch_cipher_count;
  int ch_ext39_present;
  unsigned char *ch_ext39_data;
  size_t ch_ext39_len;
  int ch_ext35;
  int ch_ext41;
  int ch_ext45;
  int ch_sni_present;
  unsigned char *ch_alpn[MAX_CH_ALPN];
  size_t ch_alpn_len[MAX_CH_ALPN];
  int ch_alpn_count;
  int tx_ext39_present;
  unsigned char *tx_ext39_data;
  size_t tx_ext39_len;
  int rx_ee_ext39_present;
  unsigned char *rx_ee_ext39_data;
  size_t rx_ee_ext39_len;
  int cipher_present;
  unsigned int cipher_id;
  unsigned char alpn_selected[64];
  unsigned int alpn_selected_len;
  int alpn_in_offer;
  int client_cert_present;
  int client_verified;
  char client_subject[1024];
  int server_cert_present;
  int server_cert_verified;
  char server_cert_subject[1024];
  int client_cert_sent;
  char injected[64];
  int server_hs_secret_present;
  unsigned char server_hs_secret[64];
  size_t server_hs_secret_len;
  int server_flight_sent;
  int flight_ext39_before;
  int flight_ext39_absent;
  int flight_cv_recomputed;
  int flight_finished_recomputed;
  int flight_cv_valid;
  int flight_finished_valid;
  int flight_ext39_sent;
  int flight_alpn_sent;
  char flight_ext_types[256];
} hs_session;

static void raw_buf_append(raw_buf *buffer, const unsigned char *data, size_t len) {
  if (len == 0) return;
  if (buffer->len + len > buffer->cap) {
    size_t capacity = buffer->cap == 0 ? 256 : buffer->cap;
    while (capacity < buffer->len + len) capacity *= 2;
    unsigned char *grown = realloc(buffer->data, capacity);
    if (grown == NULL) return;
    buffer->data = grown;
    buffer->cap = capacity;
  }
  memcpy(buffer->data + buffer->len, data, len);
  buffer->len += len;
}

static void session_init(hs_session *s, const peer_options *opt, int fd, int role) {
  memset(s, 0, sizeof *s);
  s->opt = opt;
  s->fd = fd;
  s->role = role;
  s->read_phase = 0;
  s->write_phase = 0;
  s->provided_phase = -1;
}

static void session_clear_inputs(hs_session *s) {
  for (int phase = 0; phase < 4; phase++) {
    hs_buf *buffer = s->in_head[phase];
    while (buffer != NULL) {
      hs_buf *next = buffer->next;
      free(buffer->data);
      free(buffer);
      buffer = next;
    }
    s->in_head[phase] = NULL;
    s->in_tail[phase] = NULL;
  }
}

static void session_clear_outputs(hs_session *s) {
  hs_chunk *chunk = s->out_head;
  while (chunk != NULL) {
    hs_chunk *next = chunk->next;
    free(chunk->data);
    free(chunk);
    chunk = next;
  }
  s->out_head = NULL;
  s->out_tail = NULL;
}

static void session_free(hs_session *s) {
  session_clear_inputs(s);
  session_clear_outputs(s);
  free(s->peer_ext_data);
  free(s->ch_ext39_data);
  for (int i = 0; i < s->ch_alpn_count; i++) free(s->ch_alpn[i]);
  free(s->tx_ext39_data);
  free(s->rx_ee_ext39_data);
  for (int phase = 0; phase < 4; phase++) {
    free(s->rx_parse[phase].buf);
    free(s->tx_parse[phase].buf);
    free(s->raw_in[phase].data);
  }
  if (s->ssl != NULL) SSL_free(s->ssl);
  if (s->ctx != NULL) SSL_CTX_free(s->ctx);
}

static void queue_output(hs_session *s, unsigned char phase, const unsigned char *data, size_t len) {
  hs_chunk *chunk = calloc(1, sizeof *chunk);
  if (chunk == NULL) return;
  unsigned char *copy = malloc(len > 0 ? len : 1);
  if (copy == NULL) {
    free(chunk);
    return;
  }
  if (len > 0) memcpy(copy, data, len);
  chunk->phase = phase;
  chunk->data = copy;
  chunk->len = len;
  if (s->out_tail != NULL) {
    s->out_tail->next = chunk;
  } else {
    s->out_head = chunk;
  }
  s->out_tail = chunk;
}

static void push_input(hs_session *s, unsigned char phase, const unsigned char *data, size_t len) {
  if (phase > 3 || len == 0) return;
  hs_buf *buffer = malloc(sizeof *buffer);
  if (buffer == NULL) return;
  unsigned char *copy = malloc(len);
  if (copy == NULL) {
    free(buffer);
    return;
  }
  memcpy(copy, data, len);
  buffer->data = copy;
  buffer->len = len;
  buffer->next = NULL;
  if (s->in_tail[phase] != NULL) {
    s->in_tail[phase]->next = buffer;
  } else {
    s->in_head[phase] = buffer;
  }
  s->in_tail[phase] = buffer;
}

/* ---- Handshake message parsing ---- */

static void parse_client_hello(hs_session *s, const unsigned char *body, size_t len) {
  s->ch_parsed = 1;
  s->ch_parse_ok = 0;
  size_t offset = 0;
  if (len < 2 + 32 + 1) return;
  offset += 2 + 32;
  unsigned char session_len = body[offset++];
  if (offset + session_len + 2 > len) return;
  offset += session_len;
  unsigned int ciphers_len = ((unsigned int)body[offset] << 8) | body[offset + 1];
  offset += 2;
  if (ciphers_len % 2 != 0 || offset + ciphers_len > len) return;
  s->ch_cipher_count = 0;
  for (unsigned int i = 0; i < ciphers_len && s->ch_cipher_count < 64; i += 2) {
    s->ch_ciphers[s->ch_cipher_count++] =
        ((unsigned int)body[offset + i] << 8) | body[offset + i + 1];
  }
  offset += ciphers_len;
  if (offset + 1 > len) return;
  unsigned char comp_len = body[offset++];
  if (offset + comp_len + 2 > len) return;
  offset += comp_len;
  unsigned int ext_total = ((unsigned int)body[offset] << 8) | body[offset + 1];
  offset += 2;
  if (offset + ext_total > len) return;
  size_t end = offset + ext_total;
  while (offset + 4 <= end) {
    unsigned int ext_type = ((unsigned int)body[offset] << 8) | body[offset + 1];
    unsigned int ext_len = ((unsigned int)body[offset + 2] << 8) | body[offset + 3];
    offset += 4;
    if (offset + ext_len > end) return;
    if (ext_type == 0x0039) {
      s->ch_ext39_present = 1;
      free(s->ch_ext39_data);
      s->ch_ext39_data = malloc(ext_len > 0 ? ext_len : 1);
      if (s->ch_ext39_data != NULL) {
        if (ext_len > 0) memcpy(s->ch_ext39_data, body + offset, ext_len);
        s->ch_ext39_len = ext_len;
      }
    } else if (ext_type == 16) {
      size_t p = offset;
      size_t ext_end = offset + ext_len;
      if (p + 2 <= ext_end) {
        unsigned int list_len = ((unsigned int)body[p] << 8) | body[p + 1];
        p += 2;
        if (p + list_len <= ext_end) {
          size_t q = p;
          while (q < p + list_len && q < ext_end) {
            unsigned char item_len = body[q++];
            if (q + item_len > ext_end || q + item_len > p + list_len) break;
            if (s->ch_alpn_count < MAX_CH_ALPN) {
              unsigned char *item = malloc(item_len > 0 ? item_len : 1);
              if (item != NULL) {
                if (item_len > 0) memcpy(item, body + q, item_len);
                s->ch_alpn[s->ch_alpn_count] = item;
                s->ch_alpn_len[s->ch_alpn_count] = item_len;
                s->ch_alpn_count++;
              }
            }
            q += item_len;
          }
        }
      }
    } else if (ext_type == 0) {
      s->ch_sni_present = 1;
    } else if (ext_type == 35) {
      s->ch_ext35 = 1;
    } else if (ext_type == 41) {
      s->ch_ext41 = 1;
    } else if (ext_type == 45) {
      s->ch_ext45 = 1;
    }
    offset += ext_len;
  }
  s->ch_parse_ok = 1;
}

static void append_bytes_at(unsigned char *out, size_t *pos, const unsigned char *data, size_t len) {
  memcpy(out + *pos, data, len);
  *pos += len;
}

static void append_u16_at(unsigned char *out, size_t *pos, unsigned int value) {
  out[*pos] = (unsigned char)((value >> 8) & 0xff);
  out[*pos + 1] = (unsigned char)(value & 0xff);
  *pos += 2;
}

static size_t build_synthetic_client_hello(unsigned char *out, size_t cap, int with_resumption) {
  if (cap < 256) return 0;
  size_t pos = 0;
  const unsigned char version[2] = {0x03, 0x03};
  append_bytes_at(out, &pos, version, sizeof version);
  unsigned char random[32];
  memset(random, 0x5a, sizeof random);
  append_bytes_at(out, &pos, random, sizeof random);
  out[pos++] = 0; /* empty session_id */
  append_u16_at(out, &pos, 2); /* cipher_suites length */
  const unsigned char cipher[2] = {0x13, 0x01};
  append_bytes_at(out, &pos, cipher, sizeof cipher);
  const unsigned char compression[2] = {0x01, 0x00};
  append_bytes_at(out, &pos, compression, sizeof compression);
  size_t extensions_len_offset = pos;
  append_u16_at(out, &pos, 0);
  size_t extensions_start = pos;
  /* supported_versions (43): TLS 1.3 */
  append_u16_at(out, &pos, 0x002b);
  append_u16_at(out, &pos, 3);
  const unsigned char supported_versions[3] = {0x02, 0x03, 0x04};
  append_bytes_at(out, &pos, supported_versions, sizeof supported_versions);
  /* psk_key_exchange_modes (45): psk_dhe_ke */
  append_u16_at(out, &pos, 0x002d);
  append_u16_at(out, &pos, 2);
  const unsigned char psk_modes[2] = {0x01, 0x01};
  append_bytes_at(out, &pos, psk_modes, sizeof psk_modes);
  if (with_resumption) {
    /* session_ticket (35), empty */
    append_u16_at(out, &pos, 0x0023);
    append_u16_at(out, &pos, 0);
    /* pre_shared_key (41): one identity and one 32-byte binder */
    append_u16_at(out, &pos, 0x0029);
    append_u16_at(out, &pos, 44);
    append_u16_at(out, &pos, 7); /* identities vector length */
    append_u16_at(out, &pos, 1); /* identity length */
    out[pos++] = 0xab;
    const unsigned char age[4] = {0, 0, 0, 0};
    append_bytes_at(out, &pos, age, sizeof age);
    append_u16_at(out, &pos, 33); /* binders vector length */
    out[pos++] = 0x20; /* binder length */
    unsigned char binder[32];
    memset(binder, 0xcd, sizeof binder);
    append_bytes_at(out, &pos, binder, sizeof binder);
  }
  size_t extensions_len = pos - extensions_start;
  out[extensions_len_offset] = (unsigned char)((extensions_len >> 8) & 0xff);
  out[extensions_len_offset + 1] = (unsigned char)(extensions_len & 0xff);
  return pos;
}

typedef struct {
  int with_35;
  int with_41;
  int with_ok;
  int without_35;
  int without_41;
  int without_ok;
} ch_parser_controls;

static void compute_ch_parser_controls(ch_parser_controls *out) {
  memset(out, 0, sizeof *out);
  unsigned char body[256];
  for (int which = 0; which < 2; which++) {
    size_t len = build_synthetic_client_hello(body, sizeof body, which == 0 ? 1 : 0);
    if (len == 0) continue;
    hs_session temp;
    memset(&temp, 0, sizeof temp);
    parse_client_hello(&temp, body, len);
    if (which == 0) {
      out->with_35 = temp.ch_ext35;
      out->with_41 = temp.ch_ext41;
      out->with_ok = temp.ch_parse_ok;
    } else {
      out->without_35 = temp.ch_ext35;
      out->without_41 = temp.ch_ext41;
      out->without_ok = temp.ch_parse_ok;
    }
    session_free(&temp);
  }
}

static void parse_encrypted_extensions_ext39(hs_session *s, const unsigned char *body, size_t len,
                                             int direction) {
  if (len < 2) return;
  unsigned int ext_total = ((unsigned int)body[0] << 8) | body[1];
  size_t offset = 2;
  if (offset + ext_total > len) return;
  size_t end = offset + ext_total;
  while (offset + 4 <= end) {
    unsigned int ext_type = ((unsigned int)body[offset] << 8) | body[offset + 1];
    unsigned int ext_len = ((unsigned int)body[offset + 2] << 8) | body[offset + 3];
    offset += 4;
    if (offset + ext_len > end) return;
    if (ext_type == 0x0039) {
      if (direction == 0) {
        s->rx_ee_ext39_present = 1;
        free(s->rx_ee_ext39_data);
        s->rx_ee_ext39_data = malloc(ext_len > 0 ? ext_len : 1);
        if (s->rx_ee_ext39_data != NULL) {
          if (ext_len > 0) memcpy(s->rx_ee_ext39_data, body + offset, ext_len);
          s->rx_ee_ext39_len = ext_len;
        }
      } else {
        s->tx_ext39_present = 1;
        free(s->tx_ext39_data);
        s->tx_ext39_data = malloc(ext_len > 0 ? ext_len : 1);
        if (s->tx_ext39_data != NULL) {
          if (ext_len > 0) memcpy(s->tx_ext39_data, body + offset, ext_len);
          s->tx_ext39_len = ext_len;
        }
      }
    }
    offset += ext_len;
  }
}

static void parse_certificate_present(hs_session *s, const unsigned char *body, uint32_t length) {
  if (length < 4) return;
  size_t offset = 1 + body[0];
  if (offset + 3 > (size_t)length) return;
  unsigned int list_length = ((unsigned int)body[offset] << 16) |
                             ((unsigned int)body[offset + 1] << 8) | body[offset + 2];
  if (list_length > 0) s->client_cert_sent = 1;
}

static void record_message(hs_session *s, int direction, unsigned char phase, unsigned char type,
                           const unsigned char *body, uint32_t length) {
  if (direction == 0) {
    if (s->rx_count < MAX_MSG_LOG) {
      s->rx_log[s->rx_count].phase = phase;
      s->rx_log[s->rx_count].type = type;
      s->rx_log[s->rx_count].length = length;
      s->rx_count++;
    }
  } else {
    if (s->tx_count < MAX_MSG_LOG) {
      s->tx_log[s->tx_count].phase = phase;
      s->tx_log[s->tx_count].type = type;
      s->tx_log[s->tx_count].length = length;
      s->tx_count++;
    }
  }
  if (type == 1) {
    parse_client_hello(s, body, length);
  }
  if (type == 8) {
    parse_encrypted_extensions_ext39(s, body, length, direction);
  }
  if (s->role == ROLE_CLIENT && direction == 1 && type == 11) {
    parse_certificate_present(s, body, length);
  }
}

static void parser_push(hs_session *s, msg_parser *p, int direction, unsigned char phase,
                        const unsigned char *data, size_t len) {
  if (p->broken) return;
  if (p->len + len > p->cap) {
    size_t capacity = p->cap == 0 ? 512 : p->cap;
    while (capacity < p->len + len) capacity *= 2;
    unsigned char *grown = realloc(p->buf, capacity);
    if (grown == NULL) {
      p->broken = 1;
      if (direction == 0) s->rx_parse_broken = 1; else s->tx_parse_broken = 1;
      return;
    }
    p->buf = grown;
    p->cap = capacity;
  }
  if (len > 0) memcpy(p->buf + p->len, data, len);
  p->len += len;
  size_t offset = 0;
  while (p->len - offset >= 4) {
    unsigned char type = p->buf[offset];
    uint32_t mlen = ((uint32_t)p->buf[offset + 1] << 16) | ((uint32_t)p->buf[offset + 2] << 8) |
                    (uint32_t)p->buf[offset + 3];
    if (p->len - offset < 4 + (size_t)mlen) break;
    record_message(s, direction, phase, type, p->buf + offset + 4, mlen);
    offset += 4 + (size_t)mlen;
  }
  if (offset > 0) {
    memmove(p->buf, p->buf + offset, p->len - offset);
    p->len -= offset;
  }
}

static int parsers_clean(hs_session *s) {
  if (s->rx_parse_broken || s->tx_parse_broken) return 0;
  for (int phase = 0; phase < 4; phase++) {
    if (s->rx_parse[phase].len != 0) return 0;
    if (s->tx_parse[phase].len != 0) return 0;
  }
  return 1;
}

/* ---- OpenSSL QUIC-TLS callbacks ---- */

static int crypto_send_cb(SSL *ssl, const unsigned char *buf, size_t buf_len, size_t *consumed,
                          void *arg) {
  (void)ssl;
  hs_session *s = arg;
  queue_output(s, s->write_phase, buf, buf_len);
  *consumed = buf_len;
  return 1;
}

static int crypto_recv_cb(SSL *ssl, const unsigned char **buf, size_t *bytes_read, void *arg) {
  (void)ssl;
  hs_session *s = arg;
  int phase = s->read_phase;
  if (phase < 0 || phase > 3 || s->in_head[phase] == NULL) {
    *buf = NULL;
    *bytes_read = 0;
    return 1;
  }
  *buf = s->in_head[phase]->data;
  *bytes_read = s->in_head[phase]->len;
  s->provided_phase = phase;
  return 1;
}

static int crypto_release_cb(SSL *ssl, size_t bytes_read, void *arg) {
  (void)ssl;
  hs_session *s = arg;
  int phase = s->provided_phase;
  if (phase >= 0 && phase <= 3 && s->in_head[phase] != NULL) {
    hs_buf *buffer = s->in_head[phase];
    if (bytes_read >= buffer->len) {
      s->in_head[phase] = buffer->next;
      if (s->in_head[phase] == NULL) s->in_tail[phase] = NULL;
      free(buffer->data);
      free(buffer);
    } else if (bytes_read > 0) {
      memmove(buffer->data, buffer->data + bytes_read, buffer->len - bytes_read);
      buffer->len -= bytes_read;
    }
  }
  s->provided_phase = -1;
  return 1;
}

static int phase_from_level(uint32_t level, unsigned char *phase_out) {
  switch (level) {
  case OSSL_RECORD_PROTECTION_LEVEL_NONE:
    *phase_out = 0;
    return 1;
  case OSSL_RECORD_PROTECTION_LEVEL_EARLY:
    *phase_out = 1;
    return 1;
  case OSSL_RECORD_PROTECTION_LEVEL_HANDSHAKE:
    *phase_out = 2;
    return 1;
  case OSSL_RECORD_PROTECTION_LEVEL_APPLICATION:
    *phase_out = 3;
    return 1;
  default:
    return 0;
  }
}

static void keylog_record(hs_session *s, unsigned char phase, int direction, const unsigned char *secret,
                          size_t len) {
  if (s->opt->keylog == NULL) return;
  const char *label = NULL;
  int client_to_server;
  if (s->role == ROLE_CLIENT) {
    client_to_server = direction == 1;
  } else {
    client_to_server = direction == 0;
  }
  if (phase == 2) {
    label = client_to_server ? "CLIENT_HANDSHAKE_TRAFFIC_SECRET" : "SERVER_HANDSHAKE_TRAFFIC_SECRET";
  } else if (phase == 3) {
    label = client_to_server ? "CLIENT_TRAFFIC_SECRET_0" : "SERVER_TRAFFIC_SECRET_0";
  } else {
    return;
  }
  char *hex = hex_string(secret, len);
  if (hex == NULL) return;
  fprintf(s->opt->keylog, "%s %s\n", label, hex);
  fflush(s->opt->keylog);
  free(hex);
}

static int yield_secret_cb(SSL *ssl, uint32_t prot_level, int direction,
                           const unsigned char *secret, size_t secret_len, void *arg) {
  (void)ssl;
  hs_session *s = arg;
  unsigned char phase;
  if (!phase_from_level(prot_level, &phase)) return 0;
  if (direction != 0 && direction != 1) return 0;
  if (direction == 0) {
    s->read_phase = phase;
  } else {
    s->write_phase = phase;
  }
  if (s->role == ROLE_SERVER && direction == 1 && phase == 2 && secret_len <= sizeof s->server_hs_secret) {
    memcpy(s->server_hs_secret, secret, secret_len);
    s->server_hs_secret_len = secret_len;
    s->server_hs_secret_present = 1;
  }
  keylog_record(s, phase, direction, secret, secret_len);
  return 1;
}

static int got_transport_params_cb(SSL *ssl, const unsigned char *params, size_t params_len,
                                   void *arg) {
  (void)ssl;
  hs_session *s = arg;
  unsigned char *copy = NULL;
  if (params_len > 0) {
    copy = malloc(params_len);
    if (copy == NULL) return 0;
    memcpy(copy, params, params_len);
  }
  free(s->peer_ext_data);
  s->peer_ext_data = copy;
  s->peer_ext_len = params_len;
  s->peer_ext_present = 1;
  return 1;
}

static int alert_cb(SSL *ssl, unsigned char alert_code, void *arg) {
  (void)ssl;
  hs_session *s = arg;
  s->alert_seen = 1;
  s->last_alert = alert_code;
  return 1;
}

static const OSSL_DISPATCH hs_dispatch[] = {
    {OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_SEND, (void (*)(void))crypto_send_cb},
    {OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RECV_RCD, (void (*)(void))crypto_recv_cb},
    {OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RELEASE_RCD, (void (*)(void))crypto_release_cb},
    {OSSL_FUNC_SSL_QUIC_TLS_YIELD_SECRET, (void (*)(void))yield_secret_cb},
    {OSSL_FUNC_SSL_QUIC_TLS_GOT_TRANSPORT_PARAMS, (void (*)(void))got_transport_params_cb},
    {OSSL_FUNC_SSL_QUIC_TLS_ALERT, (void (*)(void))alert_cb},
    {0, NULL},
};

/* ---- ALPN selection ---- */

static int select_alpn_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                          const unsigned char *in, unsigned int inlen, void *arg) {
  (void)ssl;
  hs_session *s = arg;
  if (s->opt->alpn_force != NULL) {
    const char *forced = s->opt->alpn_force;
    *out = (const unsigned char *)forced;
    *outlen = (unsigned char)strlen(forced);
    return SSL_TLSEXT_ERR_OK;
  }
  const char *wanted = s->opt->alpn;
  if (wanted == NULL) return SSL_TLSEXT_ERR_NOACK;
  size_t wanted_len = strlen(wanted);
  unsigned int offset = 0;
  while (offset < inlen) {
    unsigned int item_len = in[offset];
    if (offset + 1 + item_len > inlen) break;
    if ((size_t)item_len == wanted_len && memcmp(in + offset + 1, wanted, wanted_len) == 0) {
      *out = in + offset + 1;
      *outlen = (unsigned char)item_len;
      return SSL_TLSEXT_ERR_OK;
    }
    offset += 1 + item_len;
  }
  return SSL_TLSEXT_ERR_NOACK;
}

/* ---- Status capture and reporting ---- */

static void capture_status(hs_session *s) {
  if (s->ssl == NULL) return;
  const SSL_CIPHER *cipher = SSL_get_current_cipher(s->ssl);
  if (cipher == NULL) cipher = SSL_get_pending_cipher(s->ssl);
  if (cipher != NULL) {
    s->cipher_present = 1;
    s->cipher_id = SSL_CIPHER_get_protocol_id(cipher);
  }
  const unsigned char *alpn = NULL;
  unsigned int alpn_len = 0;
  SSL_get0_alpn_selected(s->ssl, &alpn, &alpn_len);
  if (alpn != NULL && alpn_len > 0) {
    if (alpn_len > sizeof s->alpn_selected) alpn_len = (unsigned int)sizeof s->alpn_selected;
    memcpy(s->alpn_selected, alpn, alpn_len);
    s->alpn_selected_len = alpn_len;
  }
  s->alpn_in_offer = 0;
  if (s->alpn_selected_len > 0) {
    for (int i = 0; i < s->ch_alpn_count; i++) {
      if (s->ch_alpn_len[i] == s->alpn_selected_len &&
          memcmp(s->ch_alpn[i], s->alpn_selected, s->alpn_selected_len) == 0) {
        s->alpn_in_offer = 1;
        break;
      }
    }
  }
  X509 *peer = SSL_get1_peer_certificate(s->ssl);
  if (peer != NULL) {
    int verified = SSL_get_verify_result(s->ssl) == X509_V_OK ? 1 : 0;
    char subject[1024] = "";
    X509_NAME *name = X509_get_subject_name(peer);
    BIO *memory = BIO_new(BIO_s_mem());
    if (name != NULL && memory != NULL && X509_NAME_print_ex(memory, name, 0, XN_FLAG_RFC2253) >= 0) {
      char *data = NULL;
      long length = BIO_get_mem_data(memory, &data);
      if (length > 0) {
        size_t copy = (size_t)length < sizeof subject - 1 ? (size_t)length : sizeof subject - 1;
        memcpy(subject, data, copy);
        subject[copy] = '\0';
      }
    }
    BIO_free(memory);
    X509_free(peer);
    if (s->role == ROLE_SERVER) {
      s->client_cert_present = 1;
      s->client_verified = verified;
      snprintf(s->client_subject, sizeof s->client_subject, "%s", subject);
    } else {
      s->server_cert_present = 1;
      s->server_cert_verified = verified;
      snprintf(s->server_cert_subject, sizeof s->server_cert_subject, "%s", subject);
    }
  }
}

static int send_report(hs_session *s, const char *key, const char *value) {
  char *line = malloc(strlen(key) + 1 + strlen(value) + 1);
  if (line == NULL) return 0;
  sprintf(line, "%s=%s", key, value);
  int sent = send_frame(s->fd, FRAME_R, 0, (const unsigned char *)line, strlen(line));
  free(line);
  return sent;
}

static int send_report_int(hs_session *s, const char *key, long value) {
  char text[64];
  snprintf(text, sizeof text, "%ld", value);
  return send_report(s, key, text);
}

static int send_report_hex(hs_session *s, const char *key, const unsigned char *data, size_t len) {
  char *hex = hex_string(data, len);
  if (hex == NULL) return 0;
  int sent = send_report(s, key, hex);
  free(hex);
  return sent;
}

static const unsigned char ticket_message[] = {
    0x04, 0x00, 0x00, 0x0f, /* NewSessionTicket, 15-byte body */
    0x00, 0x00, 0x00, 0x01, /* ticket_lifetime */
    0x00, 0x00, 0x00, 0x02, /* ticket_age_add */
    0x00,                   /* ticket_nonce length 0 */
    0x00, 0x02, 0x18, 0xaa, /* ticket with payload byte 0x18 (24) */
    0x00, 0x00              /* extensions length 0 */
};

static const unsigned char key_update_message[] = {
    0x18, 0x00, 0x00, 0x01, /* KeyUpdate, 1-byte body */
    0x00                    /* update_not_requested */
};

typedef struct {
  int count;
  unsigned phase;
  unsigned long length;
} parser_type4_control;

static void compute_parser_type4_control(parser_type4_control *out) {
  memset(out, 0, sizeof *out);
  hs_session temp;
  memset(&temp, 0, sizeof temp);
  msg_parser parser;
  memset(&parser, 0, sizeof parser);
  parser_push(&temp, &parser, 0, 3, ticket_message, sizeof ticket_message);
  for (int i = 0; i < temp.rx_count; i++) {
    if (temp.rx_log[i].type == 4) {
      out->count = 1;
      out->phase = temp.rx_log[i].phase;
      out->length = temp.rx_log[i].length;
      break;
    }
  }
  free(parser.buf);
  session_free(&temp);
}

static int serving_cert_ip_san(hs_session *s) {
  if (s->opt->cert == NULL) return 0;
  BIO *bio = BIO_new_file(s->opt->cert, "r");
  if (bio == NULL) return 0;
  X509 *cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
  BIO_free(bio);
  if (cert == NULL) return 0;
  int result = X509_check_ip_asc(cert, "127.0.0.1", 0) == 1 ? 1 : 0;
  X509_free(cert);
  ERR_clear_error();
  return result;
}

static int send_all_reports(hs_session *s) {
  int ok = 1;
  ok &= send_report(s, "role", s->role == ROLE_SERVER ? "server" : "client");
  ok &= send_report_int(s, "complete", s->complete ? 1 : 0);
  ok &= send_report_int(s, "failed", s->failed ? 1 : 0);
  if (s->cipher_present) {
    char text[16];
    snprintf(text, sizeof text, "%04x", s->cipher_id);
    ok &= send_report(s, "cipher", text);
  } else {
    ok &= send_report(s, "cipher", "none");
  }
  ok &= send_report_hex(s, "alpn_hex", s->alpn_selected, s->alpn_selected_len);
  ok &= send_report_int(s, "alpn_in_offer", s->alpn_in_offer ? 1 : 0);
  ok &= send_report_int(s, "ch_parsed", s->ch_parsed ? 1 : 0);
  ok &= send_report_int(s, "ch_parse_ok", s->ch_parse_ok ? 1 : 0);
  char *ciphers = malloc((size_t)s->ch_cipher_count * 6 + 1);
  if (ciphers != NULL) {
    ciphers[0] = '\0';
    for (int i = 0; i < s->ch_cipher_count; i++) {
      char item[8];
      snprintf(item, sizeof item, "%s%04x", i == 0 ? "" : ",", s->ch_ciphers[i]);
      strcat(ciphers, item);
    }
    ok &= send_report(s, "ch_ciphers", ciphers);
    free(ciphers);
  }
  ok &= send_report_int(s, "ch_ext_39_present", s->ch_ext39_present ? 1 : 0);
  ok &= send_report_int(s, "ch_ext_39_len", (long)s->ch_ext39_len);
  ok &= send_report_hex(s, "ch_ext_39_hex", s->ch_ext39_data, s->ch_ext39_present ? s->ch_ext39_len : 0);
  ok &= send_report_int(s, "ch_ext_35", s->ch_ext35 ? 1 : 0);
  ok &= send_report_int(s, "ch_ext_41", s->ch_ext41 ? 1 : 0);
  ok &= send_report_int(s, "ch_ext_45", s->ch_ext45 ? 1 : 0);
  ok &= send_report_int(s, "ch_sni_present", s->ch_sni_present ? 1 : 0);
  ch_parser_controls controls;
  compute_ch_parser_controls(&controls);
  ok &= send_report_int(s, "control_ch_ext_35", controls.with_35 ? 1 : 0);
  ok &= send_report_int(s, "control_ch_ext_41", controls.with_41 ? 1 : 0);
  ok &= send_report_int(s, "control_ch_parse_ok", controls.with_ok ? 1 : 0);
  ok &= send_report_int(s, "control_without_ch_ext_35", controls.without_35 ? 1 : 0);
  ok &= send_report_int(s, "control_without_ch_ext_41", controls.without_41 ? 1 : 0);
  ok &= send_report_int(s, "control_without_ch_parse_ok", controls.without_ok ? 1 : 0);
  ok &= send_report_int(s, "ch_alpn_count", (long)s->ch_alpn_count);
  for (int i = 0; i < s->ch_alpn_count; i++) {
    ok &= send_report_hex(s, "ch_alpn_offer", s->ch_alpn[i], s->ch_alpn_len[i]);
  }
  int mutual = 0;
  if (s->opt->ciphers != NULL && s->ch_parsed) {
    /* Compare the parsed ClientHello offers with the configured OpenSSL cipher string. */
    size_t cursor = 0;
    while (cursor < strlen(s->opt->ciphers)) {
      const char *name = s->opt->ciphers + cursor;
      size_t name_len = strcspn(name, ":");
      /* Match by OpenSSL's canonical suite names through a static table. */
      static const struct { const char *name; unsigned int id; } table[] = {
          {"TLS_AES_128_GCM_SHA256", 0x1301},
          {"TLS_CHACHA20_POLY1305_SHA256", 0x1303},
          {"TLS_AES_256_GCM_SHA384", 0x1302},
      };
      for (size_t t = 0; t < sizeof table / sizeof table[0]; t++) {
        if (strlen(table[t].name) == name_len && strncmp(table[t].name, name, name_len) == 0) {
          for (int c = 0; c < s->ch_cipher_count; c++) {
            if (s->ch_ciphers[c] == table[t].id) mutual = 1;
          }
        }
      }
      cursor += name_len + 1;
    }
  } else if (s->ch_parsed) {
    mutual = s->ch_cipher_count > 0;
  }
  ok &= send_report_int(s, "mutual_suite", mutual ? 1 : 0);
  ok &= send_report_int(s, "tx_ext_39_present", s->tx_ext39_present ? 1 : 0);
  ok &= send_report_int(s, "tx_ext_39_len", (long)s->tx_ext39_len);
  ok &= send_report_hex(s, "tx_ext_39_hex", s->tx_ext39_data, s->tx_ext39_present ? s->tx_ext39_len : 0);
  ok &= send_report_int(s, "unmodified_server_ext_0x39_present", s->flight_ext39_before ? 1 : 0);
  ok &= send_report_int(s, "server_ext_0x39_absent", s->flight_ext39_absent ? 1 : 0);
  ok &= send_report_int(s, "cv_recomputed", s->flight_cv_recomputed ? 1 : 0);
  ok &= send_report_int(s, "finished_recomputed", s->flight_finished_recomputed ? 1 : 0);
  ok &= send_report_int(s, "cv_signature_valid", s->flight_cv_valid ? 1 : 0);
  ok &= send_report_int(s, "finished_mac_valid", s->flight_finished_valid ? 1 : 0);
  ok &= send_report_int(s, "sent_ee_ext_0x39_present", s->flight_ext39_sent ? 1 : 0);
  ok &= send_report_int(s, "sent_ee_ext_alpn_present", s->flight_alpn_sent ? 1 : 0);
  ok &= send_report(s, "sent_ee_ext_types",
                    s->flight_ext_types[0] == '\0' ? "none" : s->flight_ext_types);
  ok &= send_report_int(s, "rx_ee_ext_39_present", s->rx_ee_ext39_present ? 1 : 0);
  ok &= send_report_int(s, "rx_ee_ext_39_len", (long)s->rx_ee_ext39_len);
  ok &= send_report_hex(s, "rx_ee_ext_39_hex", s->rx_ee_ext39_data,
                        s->rx_ee_ext39_present ? s->rx_ee_ext39_len : 0);
  ok &= send_report_int(s, "client_cert_present", s->client_cert_present ? 1 : 0);
  ok &= send_report_int(s, "client_verified", s->client_verified ? 1 : 0);
  ok &= send_report(s, "client_subject", s->client_subject);
  ok &= send_report_int(s, "server_cert_present", s->server_cert_present ? 1 : 0);
  ok &= send_report_int(s, "server_cert_verified", s->server_cert_verified ? 1 : 0);
  ok &= send_report(s, "server_cert_subject", s->server_cert_subject);
  ok &= send_report_int(s, "serving_cert_ip_san",
                        s->role == ROLE_SERVER && serving_cert_ip_san(s) ? 1 : 0);
  ok &= send_report_int(s, "client_cert_sent", s->client_cert_sent ? 1 : 0);
  parser_type4_control type4_control;
  compute_parser_type4_control(&type4_control);
  ok &= send_report_int(s, "control_parser_type4", type4_control.count);
  ok &= send_report_int(s, "control_parser_type4_phase", (long)type4_control.phase);
  ok &= send_report_int(s, "control_parser_type4_length", (long)type4_control.length);
  if (s->alert_seen) {
    char text[16];
    snprintf(text, sizeof text, "%u", (unsigned)s->last_alert);
    ok &= send_report(s, "alert", text);
  } else {
    ok &= send_report(s, "alert", "none");
  }
  ok &= send_report_int(s, "rx_frame_ok", parsers_clean(s) ? 1 : 0);
  for (int i = 0; i < s->rx_count; i++) {
    char text[64];
    snprintf(text, sizeof text, "%u:%u:%u", (unsigned)s->rx_log[i].phase, (unsigned)s->rx_log[i].type,
             (unsigned)s->rx_log[i].length);
    ok &= send_report(s, "rx_msg", text);
  }
  for (int i = 0; i < s->tx_count; i++) {
    char text[64];
    snprintf(text, sizeof text, "%u:%u:%u", (unsigned)s->tx_log[i].phase, (unsigned)s->tx_log[i].type,
             (unsigned)s->tx_log[i].length);
    ok &= send_report(s, "tx_msg", text);
  }
  for (int phase = 0; phase < 4; phase++) {
    char key[32];
    snprintf(key, sizeof key, "rx_bytes_%d", phase);
    ok &= send_report_hex(s, key, s->raw_in[phase].data, s->raw_in[phase].len);
  }
  ok &= send_report(s, "injected", s->injected[0] == '\0' ? "none" : s->injected);
  ok &= send_report_int(s, "fake_tls12", s->fake_tls12 ? 1 : 0);
  return ok;
}

/* ---- Frame flushing and inbound frame handling ---- */

static void flush_output(hs_session *s) {
  while (s->out_head != NULL) {
    hs_chunk *chunk = s->out_head;
    s->out_head = chunk->next;
    if (s->out_head == NULL) s->out_tail = NULL;
    size_t step = s->opt->out_chunk > 0 ? s->opt->out_chunk : (chunk->len > 0 ? chunk->len : 1);
    size_t offset = 0;
    while (offset < chunk->len) {
      size_t piece = chunk->len - offset;
      if (piece > step) piece = step;
      if (!send_frame(s->fd, FRAME_M, chunk->phase, chunk->data + offset, piece)) {
        break;
      }
      parser_push(s, &s->tx_parse[chunk->phase], 1, chunk->phase, chunk->data + offset, piece);
      offset += piece;
    }
    free(chunk->data);
    free(chunk);
  }
}

static void handle_inbound_message_frame(hs_session *s, unsigned char phase, const unsigned char *data,
                                         size_t len) {
  if (phase > 3) return;
  push_input(s, phase, data, len);
  raw_buf_append(&s->raw_in[phase], data, len);
  parser_push(s, &s->rx_parse[phase], 0, phase, data, len);
}

/* ---- Raw post-handshake message injections ---- */

static void send_injection(hs_session *s, const char *kind) {
  snprintf(s->injected, sizeof s->injected, "%s", kind);
  unsigned char *combined = NULL;
  size_t combined_len = 0;
  if (strcmp(kind, "ticket") == 0) {
    combined_len = sizeof ticket_message;
    combined = malloc(combined_len);
    if (combined != NULL) memcpy(combined, ticket_message, combined_len);
  } else if (strcmp(kind, "keyupdate") == 0) {
    combined_len = sizeof key_update_message;
    combined = malloc(combined_len);
    if (combined != NULL) memcpy(combined, key_update_message, combined_len);
  } else if (strcmp(kind, "ticket+keyupdate") == 0) {
    combined_len = sizeof ticket_message + sizeof key_update_message;
    combined = malloc(combined_len);
    if (combined != NULL) {
      memcpy(combined, ticket_message, sizeof ticket_message);
      memcpy(combined + sizeof ticket_message, key_update_message, sizeof key_update_message);
    }
  }
  if (combined == NULL) return;
  size_t step = s->opt->out_chunk > 0 ? s->opt->out_chunk : combined_len;
  size_t offset = 0;
  while (offset < combined_len) {
    size_t piece = combined_len - offset;
    if (piece > step) piece = step;
    if (!send_frame(s->fd, FRAME_M, 3, combined + offset, piece)) break;
    offset += piece;
  }
  free(combined);
}

/* ---- OpenSSL context setup ---- */

static SSL_CTX *make_server_context(hs_session *s) {
  const peer_options *opt = s->opt;
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  if (ctx == NULL) {
    report_openssl("server context");
    return NULL;
  }
  if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
      SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1) {
    report_openssl("server protocol versions");
    SSL_CTX_free(ctx);
    return NULL;
  }
  SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);
  SSL_CTX_set_num_tickets(ctx, 0);
  SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
  if (opt->ciphers != NULL) {
    if (SSL_CTX_set_ciphersuites(ctx, opt->ciphers) != 1) {
      report_openssl("server cipher suites");
      SSL_CTX_free(ctx);
      return NULL;
    }
  }
  if (SSL_CTX_use_certificate_chain_file(ctx, opt->cert) != 1) {
    report_openssl("server certificate");
    SSL_CTX_free(ctx);
    return NULL;
  }
  if (SSL_CTX_use_PrivateKey_file(ctx, opt->key, SSL_FILETYPE_PEM) != 1) {
    report_openssl("server private key");
    SSL_CTX_free(ctx);
    return NULL;
  }
  if (SSL_CTX_check_private_key(ctx) != 1) {
    report_openssl("server private key check");
    SSL_CTX_free(ctx);
    return NULL;
  }
  if (opt->alpn != NULL || opt->alpn_force != NULL) {
    SSL_CTX_set_alpn_select_cb(ctx, select_alpn_cb, s);
  }
  if (opt->require_client_cert != NULL) {
    if (SSL_CTX_load_verify_locations(ctx, opt->require_client_cert, NULL) != 1) {
      report_openssl("server client CA");
      SSL_CTX_free(ctx);
      return NULL;
    }
    STACK_OF(X509_NAME) *names = SSL_load_client_CA_file(opt->require_client_cert);
    if (names != NULL) {
      SSL_CTX_set_client_CA_list(ctx, names);
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
  }
  return ctx;
}

static SSL_CTX *make_client_context(hs_session *s) {
  const peer_options *opt = s->opt;
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  if (ctx == NULL) {
    report_openssl("client context");
    return NULL;
  }
  if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1 ||
      SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1) {
    report_openssl("client protocol versions");
    SSL_CTX_free(ctx);
    return NULL;
  }
  SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);
  SSL_CTX_set_num_tickets(ctx, 0);
  SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
  if (opt->ciphers != NULL) {
    if (SSL_CTX_set_ciphersuites(ctx, opt->ciphers) != 1) {
      report_openssl("client cipher suites");
      SSL_CTX_free(ctx);
      return NULL;
    }
  }
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
  SSL_CTX_set_default_verify_paths(ctx);
  if (opt->ca != NULL && SSL_CTX_load_verify_locations(ctx, opt->ca, NULL) != 1) {
    report_openssl("client CA");
    SSL_CTX_free(ctx);
    return NULL;
  }
  if (opt->cert != NULL && opt->key != NULL) {
    if (SSL_CTX_use_certificate_chain_file(ctx, opt->cert) != 1) {
      report_openssl("client certificate");
      SSL_CTX_free(ctx);
      return NULL;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, opt->key, SSL_FILETYPE_PEM) != 1) {
      report_openssl("client private key");
      SSL_CTX_free(ctx);
      return NULL;
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
      report_openssl("client private key check");
      SSL_CTX_free(ctx);
      return NULL;
    }
  }
  return ctx;
}

static int apply_alpn_offer(SSL *ssl, const char *offer) {
  if (offer == NULL || offer[0] == '\0') return 1;
  unsigned char wire[512];
  size_t used = 0;
  const char *cursor = offer;
  while (*cursor != '\0') {
    const char *comma = strchr(cursor, ',');
    size_t len = comma != NULL ? (size_t)(comma - cursor) : strlen(cursor);
    if (len == 0 || len > 255 || used + 1 + len > sizeof wire) return 0;
    wire[used++] = (unsigned char)len;
    memcpy(wire + used, cursor, len);
    used += len;
    if (comma == NULL) break;
    cursor = comma + 1;
  }
  return SSL_set_alpn_protos(ssl, wire, (unsigned int)used) == 0;
}

static int attach_quic_callbacks(hs_session *s, SSL *ssl) {
  if (SSL_set_quic_tls_cbs(ssl, hs_dispatch, s) != 1) {
    report_openssl("quic tls callbacks");
    return 0;
  }
  unsigned char empty = 0;
  const unsigned char *payload = s->opt->ext_payload != NULL ? s->opt->ext_payload : &empty;
  size_t payload_len = s->opt->ext_payload != NULL ? s->opt->ext_payload_len : 0;
  if (SSL_set_quic_tls_transport_params(ssl, payload, payload_len) != 1) {
    report_openssl("quic tls transport params");
    return 0;
  }
  return 1;
}

/* ---- Constructed server flight without extension 0x39 ---- */

static const EVP_MD *flight_md_for_suite(unsigned cipher_id, size_t *hash_len) {
  if (cipher_id == 0x1302) {
    *hash_len = 48;
    return EVP_sha384();
  }
  *hash_len = 32;
  return EVP_sha256();
}

static int parse_server_hello_cipher_id(const unsigned char *body, size_t len, unsigned *out) {
  if (len < 2 + 32 + 1) return 0;
  size_t offset = 2 + 32;
  unsigned session_id_len = body[offset++];
  if (offset + session_id_len + 2 > len) return 0;
  offset += session_id_len;
  *out = ((unsigned)body[offset] << 8) | body[offset + 1];
  return 1;
}

static int hkdf_expand_label(const EVP_MD *md, const unsigned char *secret, size_t secret_len,
                             const char *label, const unsigned char *context, size_t context_len,
                             unsigned char *out, size_t out_len) {
  unsigned char info[256];
  size_t label_text_len = strlen(label);
  size_t label_len = 6 + label_text_len;
  if (label_len > 255 || context_len > 255) return 0;
  size_t info_len = 0;
  info[info_len++] = (unsigned char)((out_len >> 8) & 0xff);
  info[info_len++] = (unsigned char)(out_len & 0xff);
  info[info_len++] = (unsigned char)label_len;
  memcpy(info + info_len, "tls13 ", 6);
  info_len += 6;
  memcpy(info + info_len, label, label_text_len);
  info_len += label_text_len;
  info[info_len++] = (unsigned char)context_len;
  if (context_len > 0) {
    memcpy(info + info_len, context, context_len);
    info_len += context_len;
  }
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

static int hmac_digest(const EVP_MD *md, const unsigned char *key, size_t key_len,
                       const unsigned char *data, size_t data_len,
                       unsigned char *out, size_t out_cap, size_t *out_len) {
  EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
  if (mac == NULL) return 0;
  EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
  int ok = 0;
  const char *digest_name = EVP_MD_get0_name(md);
  if (ctx != NULL && digest_name != NULL && strlen(digest_name) < 64) {
    char name_copy[64];
    memcpy(name_copy, digest_name, strlen(digest_name) + 1);
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, name_copy, 0);
    params[1] = OSSL_PARAM_construct_end();
    size_t len = 0;
    if (EVP_MAC_init(ctx, key, key_len, params) == 1 &&
        EVP_MAC_update(ctx, data, data_len) == 1 &&
        EVP_MAC_final(ctx, out, &len, out_cap) == 1) {
      *out_len = len;
      ok = 1;
    }
  }
  EVP_MAC_CTX_free(ctx);
  EVP_MAC_free(mac);
  return ok;
}

static const EVP_MD *scheme_digest(unsigned scheme, int *is_pss) {
  *is_pss = 0;
  switch (scheme) {
  case 0x0804:
    *is_pss = 1;
    return EVP_sha256();
  case 0x0805:
    *is_pss = 1;
    return EVP_sha384();
  case 0x0806:
    *is_pss = 1;
    return EVP_sha512();
  case 0x0401:
    return EVP_sha256();
  case 0x0501:
    return EVP_sha384();
  case 0x0601:
    return EVP_sha512();
  default:
    return NULL;
  }
}

static int sign_cv_content(const char *key_path, unsigned scheme, const unsigned char *content,
                           size_t content_len, unsigned char *sig, size_t *sig_len) {
  int is_pss = 0;
  const EVP_MD *md = scheme_digest(scheme, &is_pss);
  if (md == NULL) return 0;
  BIO *bio = BIO_new_file(key_path, "r");
  if (bio == NULL) return 0;
  EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
  BIO_free(bio);
  if (pkey == NULL) return 0;
  int ok = 0;
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  EVP_PKEY_CTX *pctx = NULL;
  if (ctx != NULL && EVP_DigestSignInit(ctx, &pctx, md, NULL, pkey) == 1) {
    int configured = 1;
    if (is_pss) {
      if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) != 1) configured = 0;
      if (configured && EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) != 1) {
        configured = 0;
      }
    } else if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) != 1) {
      configured = 0;
    }
    if (configured && EVP_DigestSign(ctx, sig, sig_len, content, content_len) == 1) ok = 1;
  }
  EVP_MD_CTX_free(ctx);
  EVP_PKEY_free(pkey);
  return ok;
}

static int verify_cv_content(const char *cert_path, unsigned scheme, const unsigned char *content,
                             size_t content_len, const unsigned char *sig, size_t sig_len) {
  int is_pss = 0;
  const EVP_MD *md = scheme_digest(scheme, &is_pss);
  if (md == NULL) return 0;
  BIO *bio = BIO_new_file(cert_path, "r");
  if (bio == NULL) return 0;
  X509 *cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
  BIO_free(bio);
  if (cert == NULL) return 0;
  EVP_PKEY *pkey = X509_get_pubkey(cert);
  X509_free(cert);
  if (pkey == NULL) return 0;
  int ok = 0;
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  EVP_PKEY_CTX *pctx = NULL;
  if (ctx != NULL && EVP_DigestVerifyInit(ctx, &pctx, md, NULL, pkey) == 1) {
    int configured = 1;
    if (is_pss) {
      if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) != 1) configured = 0;
      if (configured && EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST) != 1) {
        configured = 0;
      }
    } else if (EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) != 1) {
      configured = 0;
    }
    if (configured && EVP_DigestVerify(ctx, sig, sig_len, content, content_len) == 1) ok = 1;
  }
  EVP_MD_CTX_free(ctx);
  EVP_PKEY_free(pkey);
  return ok;
}

static int hash_transcript_parts(const EVP_MD *md, const unsigned char *const *parts,
                                 const size_t *lens, size_t count, unsigned char *out,
                                 unsigned *out_len) {
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (ctx == NULL) return 0;
  int ok = EVP_DigestInit_ex(ctx, md, NULL) == 1;
  for (size_t i = 0; ok && i < count; i++) {
    ok = EVP_DigestUpdate(ctx, parts[i], lens[i]) == 1;
  }
  if (ok) ok = EVP_DigestFinal_ex(ctx, out, out_len) == 1;
  EVP_MD_CTX_free(ctx);
  return ok;
}

typedef struct {
  unsigned char phase;
  unsigned char type;
  unsigned char *raw;
  size_t len;
} flight_msg;

static void send_modified_server_flight(hs_session *s) {
  s->server_flight_sent = 1;
  raw_buf phase_buf[4];
  memset(phase_buf, 0, sizeof phase_buf);
  hs_chunk *chunk = s->out_head;
  s->out_head = NULL;
  s->out_tail = NULL;
  while (chunk != NULL) {
    hs_chunk *next = chunk->next;
    if (chunk->phase <= 3) raw_buf_append(&phase_buf[chunk->phase], chunk->data, chunk->len);
    free(chunk->data);
    free(chunk);
    chunk = next;
  }
  flight_msg msgs[32];
  memset(msgs, 0, sizeof msgs);
  size_t msg_count = 0;
  unsigned char *new_ee_raw = NULL;
  unsigned char *new_cv_raw = NULL;
  unsigned char *new_fin_raw = NULL;
  int before_ext39 = 0;
  int sent_ext39_present = 0;
  int sent_alpn = 0;
  int cv_valid = 0;
  int finished_valid = 0;
  char ext_types[256] = "";
  size_t ext_types_len = 0;
  int failed = 0;
  for (int phase = 0; phase < 4 && !failed; phase++) {
    size_t offset = 0;
    while (offset < phase_buf[phase].len) {
      if (phase_buf[phase].len - offset < 4) {
        failed = 1;
        break;
      }
      unsigned char type = phase_buf[phase].data[offset];
      size_t mlen = ((size_t)phase_buf[phase].data[offset + 1] << 16) |
                    ((size_t)phase_buf[phase].data[offset + 2] << 8) |
                    (size_t)phase_buf[phase].data[offset + 3];
      if (phase_buf[phase].len - offset < 4 + mlen || msg_count >= 32) {
        failed = 1;
        break;
      }
      unsigned char *copy = malloc(4 + mlen);
      if (copy == NULL) {
        failed = 1;
        break;
      }
      memcpy(copy, phase_buf[phase].data + offset, 4 + mlen);
      msgs[msg_count].phase = (unsigned char)phase;
      msgs[msg_count].type = type;
      msgs[msg_count].raw = copy;
      msgs[msg_count].len = 4 + mlen;
      msg_count++;
      offset += 4 + mlen;
    }
  }
  if (!failed && (msg_count != 5 || msgs[0].type != 2 || msgs[1].type != 8 ||
                  msgs[2].type != 11 || msgs[3].type != 15 || msgs[4].type != 20)) {
    failed = 1;
  }
  unsigned cipher_id = 0;
  const EVP_MD *md = NULL;
  size_t hash_len = 0;
  if (!failed) {
    if (!parse_server_hello_cipher_id(msgs[0].raw + 4, msgs[0].len - 4, &cipher_id)) {
      failed = 1;
    } else {
      md = flight_md_for_suite(cipher_id, &hash_len);
    }
  }
  if (!failed) {
    if (!s->server_hs_secret_present || s->server_hs_secret_len != hash_len ||
        s->raw_in[0].len < 4 || s->raw_in[0].data[0] != 1) {
      failed = 1;
    } else {
      size_t ch_len = ((size_t)s->raw_in[0].data[1] << 16) |
                      ((size_t)s->raw_in[0].data[2] << 8) | (size_t)s->raw_in[0].data[3];
      if (ch_len + 4 != s->raw_in[0].len) failed = 1;
    }
  }
  if (!failed) {
    const unsigned char *ee_raw = msgs[1].raw;
    size_t ee_len = msgs[1].len;
    if (ee_len < 4 + 2) {
      failed = 1;
    } else {
      const unsigned char *body = ee_raw + 4;
      size_t body_len = ee_len - 4;
      unsigned ext_total = ((unsigned)body[0] << 8) | body[1];
      if (2 + (size_t)ext_total > body_len) {
        failed = 1;
      } else {
        new_ee_raw = malloc(4 + body_len);
        if (new_ee_raw == NULL) {
          failed = 1;
        } else {
          size_t new_ext_len = 0;
          size_t offset = 2;
          size_t end = 2 + ext_total;
          while (offset + 4 <= end && !failed) {
            unsigned ext_type = ((unsigned)body[offset] << 8) | body[offset + 1];
            unsigned ext_len = ((unsigned)body[offset + 2] << 8) | body[offset + 3];
            if (offset + 4 + ext_len > end) {
              failed = 1;
              break;
            }
            if (ext_type == 0x0039) {
              before_ext39 = 1;
              offset += 4 + ext_len;
              continue;
            }
            if (ext_type == 16) sent_alpn = 1;
            if (ext_types_len + 6 < sizeof ext_types) {
              int written = snprintf(ext_types + ext_types_len, sizeof ext_types - ext_types_len,
                                     "%s%04x", ext_types_len == 0 ? "" : ",", ext_type);
              if (written > 0) ext_types_len += (size_t)written;
            }
            memcpy(new_ee_raw + 4 + 2 + new_ext_len, body + offset, 4 + ext_len);
            new_ext_len += 4 + ext_len;
            offset += 4 + ext_len;
          }
          if (!failed) {
            unsigned char *new_body = new_ee_raw + 4;
            new_body[0] = (unsigned char)((new_ext_len >> 8) & 0xff);
            new_body[1] = (unsigned char)(new_ext_len & 0xff);
            size_t new_body_len = 2 + new_ext_len;
            new_ee_raw[0] = 8;
            new_ee_raw[1] = (unsigned char)((new_body_len >> 16) & 0xff);
            new_ee_raw[2] = (unsigned char)((new_body_len >> 8) & 0xff);
            new_ee_raw[3] = (unsigned char)(new_body_len & 0xff);
          }
        }
      }
    }
  }
  if (!failed) {
    const unsigned char *cv_raw = msgs[3].raw;
    size_t cv_body_len = msgs[3].len - 4;
    if (cv_body_len < 4) {
      failed = 1;
    } else {
      const unsigned char *cv_body = cv_raw + 4;
      unsigned scheme = ((unsigned)cv_body[0] << 8) | cv_body[1];
      size_t orig_sig_len = ((size_t)cv_body[2] << 8) | cv_body[3];
      if (4 + orig_sig_len != cv_body_len) {
        failed = 1;
      } else {
        unsigned char transcript[64];
        unsigned transcript_len = 0;
        const unsigned char *cert_parts[4] = {s->raw_in[0].data, msgs[0].raw, new_ee_raw,
                                              msgs[2].raw};
        size_t new_ee_len = 4 + 2 + ((((size_t)new_ee_raw[4] << 8) | new_ee_raw[5]));
        const size_t cert_lens[4] = {s->raw_in[0].len, msgs[0].len, new_ee_len, msgs[2].len};
        if (!hash_transcript_parts(md, cert_parts, cert_lens, 4, transcript, &transcript_len) ||
            transcript_len != hash_len) {
          failed = 1;
        } else {
          const char *context = "TLS 1.3, server CertificateVerify";
          size_t context_len = strlen(context);
          unsigned char content[256];
          memset(content, 0x20, 64);
          memcpy(content + 64, context, context_len);
          content[64 + context_len] = 0;
          memcpy(content + 64 + context_len + 1, transcript, transcript_len);
          size_t content_len = 64 + context_len + 1 + transcript_len;
          unsigned char signature[512];
          size_t signature_len = sizeof signature;
          if (!sign_cv_content(s->opt->key, scheme, content, content_len, signature,
                               &signature_len)) {
            failed = 1;
          } else {
            cv_valid = verify_cv_content(s->opt->cert, scheme, content, content_len, signature,
                                         signature_len);
            size_t cv_body_out_len = 4 + signature_len;
            new_cv_raw = malloc(4 + cv_body_out_len);
            if (new_cv_raw == NULL) {
              failed = 1;
            } else {
              new_cv_raw[0] = 15;
              new_cv_raw[1] = (unsigned char)((cv_body_out_len >> 16) & 0xff);
              new_cv_raw[2] = (unsigned char)((cv_body_out_len >> 8) & 0xff);
              new_cv_raw[3] = (unsigned char)(cv_body_out_len & 0xff);
              new_cv_raw[4] = (unsigned char)((scheme >> 8) & 0xff);
              new_cv_raw[5] = (unsigned char)(scheme & 0xff);
              new_cv_raw[6] = (unsigned char)((signature_len >> 8) & 0xff);
              new_cv_raw[7] = (unsigned char)(signature_len & 0xff);
              memcpy(new_cv_raw + 8, signature, signature_len);
              size_t new_cv_len = 4 + cv_body_out_len;
              unsigned char transcript_cv[64];
              unsigned transcript_cv_len = 0;
              const unsigned char *cv_parts[5] = {s->raw_in[0].data, msgs[0].raw, new_ee_raw,
                                                  msgs[2].raw, new_cv_raw};
              const size_t cv_lens[5] = {s->raw_in[0].len, msgs[0].len, new_ee_len,
                                         msgs[2].len, new_cv_len};
              unsigned char finished_key[64];
              if (!hash_transcript_parts(md, cv_parts, cv_lens, 5, transcript_cv,
                                         &transcript_cv_len) ||
                  transcript_cv_len != hash_len ||
                  !hkdf_expand_label(md, s->server_hs_secret, s->server_hs_secret_len, "finished",
                                     NULL, 0, finished_key, hash_len)) {
                failed = 1;
              } else {
                unsigned char verify_data[64];
                size_t verify_len = 0;
                if (!hmac_digest(md, finished_key, hash_len, transcript_cv, hash_len, verify_data,
                                 sizeof verify_data, &verify_len) ||
                    verify_len != hash_len) {
                  failed = 1;
                } else {
                  new_fin_raw = malloc(4 + hash_len);
                  if (new_fin_raw == NULL) {
                    failed = 1;
                  } else {
                    new_fin_raw[0] = 20;
                    new_fin_raw[1] = 0;
                    new_fin_raw[2] = 0;
                    new_fin_raw[3] = (unsigned char)hash_len;
                    memcpy(new_fin_raw + 4, verify_data, hash_len);
                    unsigned char check_data[64];
                    size_t check_len = 0;
                    finished_valid = hmac_digest(md, finished_key, hash_len, transcript_cv, hash_len,
                                                 check_data, sizeof check_data, &check_len) &&
                                     check_len == hash_len &&
                                     memcmp(check_data, new_fin_raw + 4, hash_len) == 0;
                  }
                }
              }
            }
          }
        }
      }
    }
  }
  if (!failed) {
    unsigned char *send_raw[5] = {msgs[0].raw, new_ee_raw, msgs[2].raw, new_cv_raw, new_fin_raw};
    size_t send_len[5] = {msgs[0].len, 4 + 2 + ((((size_t)new_ee_raw[4] << 8) | new_ee_raw[5])),
                          msgs[2].len, 4 + 4 + ((((size_t)new_cv_raw[6] << 8) | new_cv_raw[7])),
                          4 + hash_len};
    for (int i = 0; i < 5; i++) {
      unsigned char phase = msgs[i].phase;
      if (!send_frame(s->fd, FRAME_M, phase, send_raw[i], send_len[i])) break;
      parser_push(s, &s->tx_parse[phase], 1, phase, send_raw[i], send_len[i]);
    }
    s->flight_ext39_before = before_ext39 ? 1 : 0;
    s->flight_ext39_absent = (before_ext39 && !sent_ext39_present) ? 1 : 0;
    s->flight_cv_recomputed = 1;
    s->flight_finished_recomputed = 1;
    s->flight_cv_valid = cv_valid ? 1 : 0;
    s->flight_finished_valid = finished_valid ? 1 : 0;
    s->flight_ext39_sent = sent_ext39_present ? 1 : 0;
    s->flight_alpn_sent = sent_alpn ? 1 : 0;
    snprintf(s->flight_ext_types, sizeof s->flight_ext_types, "%s", ext_types);
  } else {
    s->failed = 1;
  }
  free(new_ee_raw);
  free(new_cv_raw);
  free(new_fin_raw);
  for (size_t i = 0; i < msg_count; i++) free(msgs[i].raw);
  for (int phase = 0; phase < 4; phase++) free(phase_buf[phase].data);
}

/* ---- Client host verification ---- */

static int host_is_ip_literal(const char *host) {
  struct in_addr v4;
  struct in6_addr v6;
  return inet_pton(AF_INET, host, &v4) == 1 || inet_pton(AF_INET6, host, &v6) == 1;
}

static int configure_client_identity(SSL *ssl, const char *host) {
  X509_VERIFY_PARAM *param = SSL_get0_param(ssl);
  if (host_is_ip_literal(host)) {
    if (X509_VERIFY_PARAM_set1_ip_asc(param, host) != 1) return 0;
  } else {
    if (SSL_set_tlsext_host_name(ssl, host) != 1) return 0;
    if (SSL_set1_host(ssl, host) != 1) return 0;
  }
  return 1;
}

/* ---- Server connection serving ---- */

static void server_step(hs_session *s) {
  if (s->ssl == NULL) return;
  if (s->complete || s->failed) {
    capture_status(s);
    return;
  }
  ERR_clear_error();
  int result = SSL_do_handshake(s->ssl);
  if (s->opt->strip_ext39 && !s->server_flight_sent && s->out_head != NULL) {
    send_modified_server_flight(s);
  } else {
    flush_output(s);
  }
  if (s->failed) {
    capture_status(s);
    return;
  }
  if (result == 1) {
    s->complete = 1;
    capture_status(s);
    return;
  }
  int error = SSL_get_error(s->ssl, result);
  if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE ||
      error == SSL_ERROR_WANT_CLIENT_HELLO_CB || error == SSL_ERROR_WANT_X509_LOOKUP ||
      error == SSL_ERROR_WANT_RETRY_VERIFY) {
    capture_status(s);
    return;
  }
  s->failed = 1;
  capture_status(s);
  ERR_clear_error();
}

static void serve_fake_tls12_connection(const peer_options *opt, int fd) {
  hs_session s;
  session_init(&s, opt, fd, ROLE_SERVER);
  for (;;) {
    unsigned char kind = 0;
    unsigned char phase = 0;
    unsigned char *payload = NULL;
    size_t len = 0;
    int rc = recv_frame(fd, &kind, &phase, &payload, &len);
    if (rc <= 0) {
      free(payload);
      break;
    }
    if (kind == FRAME_M) {
      handle_inbound_message_frame(&s, phase, payload, len);
    } else if (kind == FRAME_F) {
      /* A TLS 1.2 ServerHello: legacy_version 0x0303, random of zeros, no session id, a TLS 1.2 cipher,
         no compression, and no supported_versions extension. The client requires TLS 1.3. */
      unsigned char server_hello[44];
      memset(server_hello, 0, sizeof server_hello);
      server_hello[0] = 0x02;
      server_hello[1] = 0x00;
      server_hello[2] = 0x00;
      server_hello[3] = 0x28; /* 40-byte body */
      server_hello[4] = 0x03;
      server_hello[5] = 0x03;
      for (int i = 0; i < 32; i++) server_hello[6 + i] = (unsigned char)(0x20 + i);
      server_hello[38] = 0x00; /* session_id length */
      server_hello[39] = 0xc0;
      server_hello[40] = 0x2f; /* TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 */
      server_hello[41] = 0x00; /* compression */
      server_hello[42] = 0x00; /* extensions length */
      server_hello[43] = 0x00;
      send_frame(fd, FRAME_M, 0, server_hello, sizeof server_hello);
      s.fake_tls12 = 1;
      send_all_reports(&s);
      send_frame(fd, FRAME_W, 0, NULL, 0);
    }
    free(payload);
  }
  session_free(&s);
}

typedef struct {
  int complete;
  int failed;
  int alert_seen;
  unsigned char last_alert;
} peer_summary;

static void serve_hs_connection(const peer_options *opt, int fd, int role, peer_summary *summary) {
  hs_session s;
  session_init(&s, opt, fd, role);
  SSL_CTX *ctx = role == ROLE_SERVER ? make_server_context(&s) : make_client_context(&s);
  if (ctx == NULL) {
    session_free(&s);
    return;
  }
  s.ctx = ctx;
  SSL *ssl = SSL_new(ctx);
  if (ssl == NULL) {
    report_openssl("handshake session");
    session_free(&s);
    return;
  }
  s.ssl = ssl;
  if (role == ROLE_SERVER) {
    SSL_set_accept_state(ssl);
  } else {
    SSL_set_connect_state(ssl);
    if (!configure_client_identity(ssl, opt->host)) {
      report_openssl("client host verification");
      session_free(&s);
      return;
    }
    if (!apply_alpn_offer(ssl, opt->alpn_offer)) {
      report_openssl("client ALPN offer");
      session_free(&s);
      return;
    }
  }
  if (!attach_quic_callbacks(&s, ssl)) {
    session_free(&s);
    return;
  }
  for (;;) {
    unsigned char kind = 0;
    unsigned char phase = 0;
    unsigned char *payload = NULL;
    size_t len = 0;
    int rc = recv_frame(fd, &kind, &phase, &payload, &len);
    if (rc <= 0) {
      free(payload);
      break;
    }
    if (kind == FRAME_M) {
      handle_inbound_message_frame(&s, phase, payload, len);
    } else if (kind == FRAME_F) {
      server_step(&s);
      send_all_reports(&s);
      send_frame(fd, FRAME_W, 0, NULL, 0);
    } else if (kind == FRAME_I) {
      char request[64];
      size_t copy = len < sizeof request - 1 ? len : sizeof request - 1;
      if (copy > 0) memcpy(request, payload, copy);
      request[copy] = '\0';
      send_injection(&s, request);
      send_all_reports(&s);
      send_frame(fd, FRAME_W, 0, NULL, 0);
    }
    free(payload);
  }
  if (summary != NULL) {
    summary->complete = s.complete;
    summary->failed = s.failed;
    summary->alert_seen = s.alert_seen;
    summary->last_alert = s.last_alert;
  }
  session_free(&s);
}

/* ---- Reference client ---- */

static int connect_loopback(int port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return -1;
  struct sockaddr_in address;
  memset(&address, 0, sizeof address);
  address.sin_family = AF_INET;
  address.sin_port = htons((uint16_t)port);
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (connect(fd, (struct sockaddr *)&address, sizeof address) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static void set_socket_timeout(int fd) {
  struct timeval timeout;
  timeout.tv_sec = PEER_SOCKET_TIMEOUT_SECONDS;
  timeout.tv_usec = 0;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout);
}

static int run_reference_client(const peer_options *opt) {
  signal(SIGPIPE, SIG_IGN);
  int fd = connect_loopback(opt->connect_port);
  if (fd < 0) {
    fprintf(stderr, "peer: reference client could not connect: %s\n", strerror(errno));
    return 3;
  }
  set_socket_timeout(fd);
  hs_session s;
  session_init(&s, opt, fd, ROLE_CLIENT);
  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  if (ctx == NULL) {
    report_openssl("client context");
    session_free(&s);
    close(fd);
    return 4;
  }
  s.ctx = ctx;
  SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
  SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
  SSL_CTX_set_default_verify_paths(ctx);
  if (opt->ca != NULL && SSL_CTX_load_verify_locations(ctx, opt->ca, NULL) != 1) {
    report_openssl("client CA");
    session_free(&s);
    close(fd);
    return 4;
  }
  if (opt->cert != NULL && opt->key != NULL) {
    if (SSL_CTX_use_certificate_chain_file(ctx, opt->cert) != 1) {
      report_openssl("client certificate");
      session_free(&s);
      close(fd);
      return 4;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, opt->key, SSL_FILETYPE_PEM) != 1) {
      report_openssl("client private key");
      session_free(&s);
      close(fd);
      return 4;
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
      report_openssl("client private key check");
      session_free(&s);
      close(fd);
      return 4;
    }
  }
  SSL *ssl = SSL_new(ctx);
  if (ssl == NULL) {
    report_openssl("client session");
    session_free(&s);
    close(fd);
    return 4;
  }
  s.ssl = ssl;
  SSL_set_connect_state(ssl);
  configure_client_identity(ssl, opt->host);
  unsigned char alpn_wire[256];
  size_t alpn_len = strlen(opt->client_alpn);
  if (alpn_len > 254) alpn_len = 254;
  alpn_wire[0] = (unsigned char)alpn_len;
  memcpy(alpn_wire + 1, opt->client_alpn, alpn_len);
  SSL_set_alpn_protos(ssl, alpn_wire, (unsigned int)(alpn_len + 1));
  if (!attach_quic_callbacks(&s, ssl)) {
    session_free(&s);
    close(fd);
    return 4;
  }

  for (int turn = 0; turn < 16; turn++) {
    ERR_clear_error();
    int result = SSL_do_handshake(ssl);
    flush_output(&s);
    if (result == 1) {
      s.complete = 1;
      capture_status(&s);
    } else {
      int error = SSL_get_error(ssl, result);
      if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
        s.failed = 1;
        capture_status(&s);
        break;
      }
    }
    if (!send_frame(fd, FRAME_F, 0, NULL, 0)) break;
    int turn_done = 0;
    while (!turn_done) {
      unsigned char kind = 0;
      unsigned char phase = 0;
      unsigned char *payload = NULL;
      size_t len = 0;
      int rc = recv_frame(fd, &kind, &phase, &payload, &len);
      if (rc <= 0) {
        free(payload);
        turn_done = 1;
        break;
      }
      if (kind == FRAME_M) {
        handle_inbound_message_frame(&s, phase, payload, len);
      } else if (kind == FRAME_W) {
        turn_done = 1;
      }
      free(payload);
    }
    if (s.failed || s.complete) break;
  }
  capture_status(&s);
  char alert_text[16];
  if (s.alert_seen) {
    snprintf(alert_text, sizeof alert_text, "%u", (unsigned)s.last_alert);
  } else {
    snprintf(alert_text, sizeof alert_text, "none");
  }
  printf("reference-client: complete=%d failed=%d alert=%s verify=%ld cipher=", s.complete ? 1 : 0,
         s.failed ? 1 : 0, alert_text, (long)SSL_get_verify_result(ssl));
  if (s.cipher_present) {
    printf("%04x\n", s.cipher_id);
  } else {
    printf("none\n");
  }
  fflush(stdout);
  session_free(&s);
  close(fd);
  return 0;
}

/* ---- Main ---- */

static int run_server(const peer_options *opt) {
  signal(SIGPIPE, SIG_IGN);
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
  address.sin_port = htons((uint16_t)opt->port);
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
  if (listen(listen_fd, 8) != 0) {
    fprintf(stderr, "peer: listen failed: %s\n", strerror(errno));
    close(listen_fd);
    return 3;
  }
  printf("peer: listening %s:%u\n", host, (unsigned)ntohs(address.sin_port));
  fflush(stdout);

  for (;;) {
    struct pollfd ready = {.fd = listen_fd, .events = POLLIN, .revents = 0};
    int polled = poll(&ready, 1, PEER_ACCEPT_TIMEOUT_MS);
    if (polled <= 0) break;
    int connection = accept(listen_fd, NULL, NULL);
    if (connection < 0) {
      if (errno == EINTR) continue;
      break;
    }
    set_socket_timeout(connection);
    if (strcmp(opt->mode, "reference-server") == 0) {
      peer_summary summary;
      memset(&summary, 0, sizeof summary);
      serve_hs_connection(opt, connection, ROLE_SERVER, &summary);
      shutdown(connection, SHUT_RDWR);
      close(connection);
      char alert_text[16];
      if (summary.alert_seen) {
        snprintf(alert_text, sizeof alert_text, "%u", (unsigned)summary.last_alert);
      } else {
        snprintf(alert_text, sizeof alert_text, "none");
      }
      printf("reference-server: complete=%d failed=%d alert=%s\n", summary.complete, summary.failed,
             alert_text);
      fflush(stdout);
      break;
    }
    if (opt->fake_tls12) {
      serve_fake_tls12_connection(opt, connection);
    } else if (strcmp(opt->mode, "client") == 0) {
      serve_hs_connection(opt, connection, ROLE_CLIENT, NULL);
    } else {
      serve_hs_connection(opt, connection, ROLE_SERVER, NULL);
    }
    shutdown(connection, SHUT_RDWR);
    close(connection);
  }
  close(listen_fd);
  return 0;
}

int main(int argc, char **argv) {
  peer_options options;
  if (!parse_options(argc, argv, &options)) {
    return 2;
  }
  setvbuf(stdout, NULL, _IOLBF, 0);
  int status;
  if (strcmp(options.mode, "reference-client") == 0) {
    status = run_reference_client(&options);
  } else {
    status = run_server(&options);
  }
  if (options.keylog != NULL) fclose(options.keylog);
  free(options.ext_payload);
  return status;
}
