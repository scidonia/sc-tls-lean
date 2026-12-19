#!/usr/bin/env bash
#
# The record-free TLS 1.3 handshake conformance runner.
#
# Generates fresh credentials under a temporary directory, builds the independent OpenSSL QUIC-TLS peer
# fixture, starts the peers a case needs on loopback, and runs one invocation of the contract executable per
# case. Each invocation's single result line is checked against its own exit status; a valgrind run also
# requires zero definite and indirect leaks.
#
# Usage:
#   tests/handshake/run.sh                    all H cases (H1-H8, H10-H16, H18-H31)
#   tests/handshake/run.sh --case H16         one named case, with its peers
#   tests/handshake/run.sh --case H16 --valgrind
#   tests/handshake/run.sh --valgrind         all H cases under memcheck
#
# Exit status: 0 every selected case passed; 1 a case failed; 2 the harness could not run.

set -u -o pipefail
export LC_ALL=C

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd) || {
  printf 'handshake: cannot resolve the script directory\n' >&2
  exit 2
}
root=$(CDPATH='' cd -- "$here/../.." && pwd) || {
  printf 'handshake: cannot resolve the repository root\n' >&2
  exit 2
}

binary="$root/.lake/build/bin/tls-contract"
peer_source="$root/fixtures/handshake/peer.c"

filter=""
filter_set=0
use_valgrind=0
while [ "$#" -gt 0 ]; do
  case $1 in
  --case)
    if [ "$#" -lt 2 ]; then
      printf 'handshake: --case needs a case name\n' >&2
      exit 2
    fi
    filter=$2
    filter_set=1
    shift 2
    ;;
  --case=*)
    filter=${1#*=}
    filter_set=1
    shift
    ;;
  --valgrind)
    use_valgrind=1
    shift
    ;;
  *)
    printf 'handshake: unknown argument %s\n' "$1" >&2
    exit 2
    ;;
  esac
done

if [ "$filter_set" -eq 1 ]; then
  case $filter in
  H1 | H2 | H3 | H4 | H5 | H6 | H7 | H8 | H10 | H11 | H12 | H13 | H14 | H15 | H16 | H18 | \
    H19 | H20 | H21 | H22 | H23 | H24 | H25 | H26 | H27 | H28 | H29 | H30 | H31) ;;
  *)
    printf 'handshake: unknown case %s\n' "$filter" >&2
    exit 2
    ;;
  esac
fi

for tool in cp openssl mktemp timeout cmp chmod cat sed wc head grep; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'handshake: %s is not on PATH\n' "$tool" >&2
    exit 2
  fi
done
if ! command -v "${CC:-cc}" >/dev/null 2>&1; then
  printf 'handshake: no C compiler on PATH\n' >&2
  exit 2
fi
if [ "$use_valgrind" -eq 1 ] && ! command -v valgrind >/dev/null 2>&1; then
  printf 'handshake: valgrind is not on PATH\n' >&2
  exit 2
fi
if [ ! -x "$binary" ]; then
  printf 'handshake: %s is missing or not executable; build the tls-contract executable first\n' "$binary" >&2
  exit 2
fi
if [ ! -f "$peer_source" ]; then
  printf 'handshake: the peer fixture %s is missing\n' "$peer_source" >&2
  exit 2
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sc-tls-handshake.XXXXXX") || {
  printf 'handshake: cannot create a temporary directory\n' >&2
  exit 2
}

peer_pids=()
last_peer_port=""
last_peer_pid=""
last_ref_alert=""
cases=0
case_passed=0
case_failed=0
harness_errors=0

harness_problem() {
  harness_errors=$((harness_errors + 1))
  printf 'handshake: %s\n' "$1" >&2
}

stop_one_peer() {
  local pid=$1
  [ -z "${pid:-}" ] && return 0
  kill -0 "$pid" 2>/dev/null || { wait "$pid" 2>/dev/null || true; return 0; }
  kill -TERM "$pid" 2>/dev/null || true
  local waited=0
  while kill -0 "$pid" 2>/dev/null && [ "$waited" -lt 20 ]; do
    sleep 0.1
    waited=$((waited + 1))
  done
  if kill -0 "$pid" 2>/dev/null; then
    kill -KILL "$pid" 2>/dev/null || true
  fi
  wait "$pid" 2>/dev/null || true
}

stop_peers() {
  local pid
  for pid in "${peer_pids[@]}"; do
    stop_one_peer "$pid"
  done
  peer_pids=()
}

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  stop_peers
  if [ -n "${tmp:-}" ] && [ -d "$tmp" ]; then
    if ! rm -rf "$tmp"; then
      printf 'handshake: could not remove the temporary directory %s; it is retained\n' "$tmp" >&2
      if [ "$status" -eq 0 ]; then
        status=2
      fi
    fi
  fi
  exit "$status"
}
trap cleanup EXIT INT TERM

generate_credentials() {
  local dir=$1
  if ! openssl req -x509 -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/ca.key" -out "$dir/ca.crt" -days 2 \
    -subj "/CN=sc-tls handshake CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" >"$dir/ca.log" 2>&1; then
    printf 'handshake: could not generate the trusted CA\n' >&2
    return 1
  fi
  printf '%s\n' \
    'basicConstraints=critical,CA:FALSE' \
    'keyUsage=critical,digitalSignature,keyEncipherment' \
    'extendedKeyUsage=serverAuth' \
    'subjectAltName=DNS:localhost' >"$dir/localhost.ext"
  if ! openssl req -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/server.key" -out "$dir/server.csr" -subj "/CN=localhost" >"$dir/server.log" 2>&1 ||
    ! openssl x509 -req -in "$dir/server.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
      -CAcreateserial -out "$dir/server.crt" -days 2 -sha256 \
      -extfile "$dir/localhost.ext" >>"$dir/server.log" 2>&1; then
    printf 'handshake: could not generate the trusted localhost leaf\n' >&2
    return 1
  fi
  printf '%s\n' \
    'basicConstraints=critical,CA:FALSE' \
    'keyUsage=critical,digitalSignature,keyEncipherment' \
    'extendedKeyUsage=serverAuth' \
    'subjectAltName=IP:127.0.0.1' >"$dir/ip.ext"
  if ! openssl req -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/ip-server.key" -out "$dir/ip-server.csr" -subj "/CN=127.0.0.1" \
    >"$dir/ip-server.log" 2>&1 ||
    ! openssl x509 -req -in "$dir/ip-server.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
      -CAcreateserial -out "$dir/ip-server.crt" -days 2 -sha256 \
      -extfile "$dir/ip.ext" >>"$dir/ip-server.log" 2>&1; then
    printf 'handshake: could not generate the trusted IP leaf\n' >&2
    return 1
  fi
  if ! openssl req -x509 -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/badca.key" -out "$dir/badca.crt" -days 2 \
    -subj "/CN=sc-tls handshake untrusted CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" >"$dir/badca.log" 2>&1; then
    printf 'handshake: could not generate the untrusted CA\n' >&2
    return 1
  fi
  if ! openssl req -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/badsrv.key" -out "$dir/badsrv.csr" -subj "/CN=localhost" >"$dir/badsrv.log" 2>&1 ||
    ! openssl x509 -req -in "$dir/badsrv.csr" -CA "$dir/badca.crt" -CAkey "$dir/badca.key" \
      -CAcreateserial -out "$dir/badsrv.crt" -days 2 -sha256 \
      -extfile "$dir/localhost.ext" >>"$dir/badsrv.log" 2>&1; then
    printf 'handshake: could not generate the untrusted localhost leaf\n' >&2
    return 1
  fi
  if ! openssl req -x509 -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/client-ca.key" -out "$dir/client-ca.crt" -days 2 \
    -subj "/CN=sc-tls handshake client CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" >"$dir/client-ca.log" 2>&1; then
    printf 'handshake: could not generate the client CA\n' >&2
    return 1
  fi
  printf '%s\n' \
    'basicConstraints=critical,CA:FALSE' \
    'keyUsage=critical,digitalSignature,keyEncipherment' \
    'extendedKeyUsage=clientAuth' >"$dir/client.ext"
  if ! openssl req -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/client.key" -out "$dir/client.csr" \
    -subj "/CN=sc-tls handshake client identity" >"$dir/client.log" 2>&1 ||
    ! openssl x509 -req -in "$dir/client.csr" -CA "$dir/client-ca.crt" -CAkey "$dir/client-ca.key" \
      -CAcreateserial -out "$dir/client.crt" -days 2 -sha256 \
      -extfile "$dir/client.ext" >>"$dir/client.log" 2>&1; then
    printf 'handshake: could not generate the client identity leaf\n' >&2
    return 1
  fi
  if ! openssl req -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/temp-client.key" -out "$dir/temp-client.csr" \
    -subj "/CN=sc-tls handshake temp client identity" >"$dir/temp-client.log" 2>&1 ||
    ! openssl x509 -req -in "$dir/temp-client.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
      -CAcreateserial -out "$dir/temp-client.crt" -days 2 -sha256 \
      -extfile "$dir/client.ext" >>"$dir/temp-client.log" 2>&1; then
    printf 'handshake: could not generate the temp-CA client identity leaf\n' >&2
    return 1
  fi
  if ! openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
    -out "$dir/client-other.key" >"$dir/client-other.log" 2>&1; then
    printf 'handshake: could not generate the second client key\n' >&2
    return 1
  fi
  printf 'not a PEM certificate\n' >"$dir/client-bad.crt"
  printf 'not a PEM private key\n' >"$dir/client-bad.key"
  printf 'not a PEM server certificate\n' >"$dir/server-bad.crt"
  printf 'not a PEM server key\n' >"$dir/server-bad.key"
  return 0
}

if ! generate_credentials "$tmp"; then
  exit 2
fi
ca_cert="$tmp/ca.crt"
server_cert="$tmp/server.crt"
server_key="$tmp/server.key"
ip_server_cert="$tmp/ip-server.crt"
ip_server_key="$tmp/ip-server.key"
bad_server_cert="$tmp/badsrv.crt"
bad_server_key="$tmp/badsrv.key"
client_ca="$tmp/client-ca.crt"
client_cert="$tmp/client.crt"
client_key="$tmp/client.key"
client_other_key="$tmp/client-other.key"
client_bad_cert="$tmp/client-bad.crt"
client_bad_key="$tmp/client-bad.key"
temp_client_cert="$tmp/temp-client.crt"
temp_client_key="$tmp/temp-client.key"
server_bad_cert="$tmp/server-bad.crt"
server_bad_key="$tmp/server-bad.key"

peer_binary="$tmp/peer"
if ! "${CC:-cc}" -O2 -Wall -Wextra -o "$peer_binary" "$peer_source" -lssl -lcrypto \
  >"$tmp/peer-build.log" 2>&1; then
  printf 'handshake: could not build the peer fixture\n' >&2
  sed 's/^/    /' "$tmp/peer-build.log" >&2
  exit 2
fi

start_peer() {
  local label=$1
  shift
  local out="$tmp/peer-$label.out"
  local err="$tmp/peer-$label.err"
  : >"$out"
  : >"$err"
  "$peer_binary" --port 0 "$@" >"$out" 2>"$err" &
  local pid=$!
  peer_pids+=("$pid")
  last_peer_pid=$pid
  local waited=0
  while :; do
    if [ -s "$out" ]; then
      local line=""
      IFS= read -r line <"$out" || true
      case $line in
      "peer: listening 127.0.0.1:"*)
        last_peer_port="${line##*:}"
        break
        ;;
      *)
        harness_problem "$label: unexpected peer readiness line: $line"
        return 1
        ;;
      esac
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      harness_problem "$label: the peer exited before reporting readiness (stderr: $err)"
      return 1
    fi
    if [ "$waited" -ge 100 ]; then
      harness_problem "$label: the peer did not report readiness within 10s"
      return 1
    fi
    sleep 0.1
    waited=$((waited + 1))
  done
  case $last_peer_port in
  '' | *[!0-9]*)
    harness_problem "$label: the peer reported a non-numeric port: $last_peer_port"
    return 1
    ;;
  esac
  if [ "$last_peer_port" -lt 1 ] || [ "$last_peer_port" -gt 65535 ]; then
    harness_problem "$label: the peer reported an out-of-range port: $last_peer_port"
    return 1
  fi
  printf 'handshake: %s peer pid %s bound 127.0.0.1:%s\n' "$label" "$pid" "$last_peer_port"
  return 0
}

capture_reference_alert() {
  local label=$1
  local port=$2
  local host=$3
  local out="$tmp/reference-$label.out"
  local err="$tmp/reference-$label.err"
  local status=0
  timeout 30 "$peer_binary" --mode reference-client --connect-port "$port" \
    --ca "$ca_cert" --host "$host" >"$out" 2>"$err" || status=$?
  if [ "$status" -ne 0 ]; then
    harness_problem "$label: the reference client exited $status"
    sed 's/^/    /' "$err" >&2
    return 1
  fi
  local line
  line=$(head -n 1 "$out")
  last_ref_alert=$(printf '%s\n' "$line" | sed -n 's/.* alert=\([0-9][0-9]*\).*/\1/p')
  if [ -z "$last_ref_alert" ]; then
    harness_problem "$label: the reference client reported no numeric alert: $line"
    return 1
  fi
  printf 'handshake: %s reference client: %s (alert %s)\n' "$label" "$line" "$last_ref_alert"
  return 0
}

capture_reference_server_alert() {
  local label=$1
  local ca=$2
  shift 2
  if ! start_peer "$label" --mode reference-server --cert "$server_cert" --key "$server_key" \
    --require-client-cert "$ca"; then
    return 1
  fi
  local port=$last_peer_port
  local out="$tmp/refclient-$label.out"
  local err="$tmp/refclient-$label.err"
  local status=0
  timeout 30 "$peer_binary" --mode reference-client --connect-port "$port" \
    --ca "$ca" --host localhost "$@" >"$out" 2>"$err" || status=$?
  if [ "$status" -ne 0 ]; then
    harness_problem "$label: the reference client exited $status"
    sed 's/^/    /' "$err" >&2
    return 1
  fi
  local server_out="$tmp/peer-$label.out"
  local line=""
  local waited=0
  while [ "$waited" -lt 150 ]; do
    line=$(grep -m 1 '^reference-server:' "$server_out" 2>/dev/null || true)
    if [ -n "$line" ]; then
      break
    fi
    if ! kill -0 "$last_peer_pid" 2>/dev/null; then
      line=$(grep -m 1 '^reference-server:' "$server_out" 2>/dev/null || true)
      break
    fi
    sleep 0.1
    waited=$((waited + 1))
  done
  if [ -z "$line" ]; then
    harness_problem "$label: the reference server reported no alert line (stderr: $server_out)"
    return 1
  fi
  last_ref_alert=$(printf '%s\n' "$line" | sed -n 's/.* alert=\([0-9][0-9]*\).*/\1/p')
  if [ -z "$last_ref_alert" ]; then
    harness_problem "$label: the reference server reported no numeric alert: $line"
    return 1
  fi
  printf 'handshake: %s reference server: %s (alert %s)\n' "$label" "$line" "$last_ref_alert"
  return 0
}

invoke_case() {
  local case_name=$1
  shift
  cases=$((cases + 1))
  local stdout_file="$tmp/stdout-$case_name.log"
  local stderr_file="$tmp/stderr-$case_name.log"
  local valgrind_log=""
  local status=0

  if [ "$use_valgrind" -eq 1 ]; then
    valgrind_log="$tmp/valgrind-$case_name.log"
    timeout 300 valgrind --tool=memcheck --leak-check=full \
      --show-leak-kinds=definite,indirect,possible \
      --errors-for-leak-kinds=definite,indirect \
      --error-exitcode=99 --num-callers=24 --log-file="$valgrind_log" \
      "$binary" --case "$case_name" "$@" >"$stdout_file" 2>"$stderr_file"
    status=$?
  else
    timeout 120 "$binary" --case "$case_name" "$@" >"$stdout_file" 2>"$stderr_file"
    status=$?
  fi

  if [ "$status" -eq 124 ]; then
    harness_problem "$case_name: the invocation did not finish within its deadline"
    return
  fi
  if [ "$status" -eq 126 ] || [ "$status" -eq 127 ]; then
    harness_problem "$case_name: could not launch $binary (exit $status)"
    [ -s "$stderr_file" ] && sed 's/^/handshake: stderr: /' "$stderr_file" >&2
    return
  fi
  if [ "$status" -eq 2 ]; then
    harness_problem "$case_name: the case runner rejected its arguments"
    [ -s "$stderr_file" ] && sed 's/^/handshake: stderr: /' "$stderr_file" >&2
    return
  fi

  local valgrind_clean=1
  if [ "$use_valgrind" -eq 1 ]; then
    if [ ! -f "$valgrind_log" ]; then
      harness_problem "$case_name: valgrind wrote no log at $valgrind_log"
      return
    fi
    local definitely_lost indirectly_lost
    definitely_lost=$(sed -n 's/.*definitely lost: *//p' "$valgrind_log")
    indirectly_lost=$(sed -n 's/.*indirectly lost: *//p' "$valgrind_log")
    local loss_pattern='^([0-9]+|[0-9]{1,3}(,[0-9]{3})+) bytes in ([0-9]+|[0-9]{1,3}(,[0-9]{3})+) blocks$'
    if ! printf '%s\n' "$definitely_lost" | grep -Eq "$loss_pattern"; then
      harness_problem "$case_name: malformed or missing valgrind definitely-lost count"
      return
    fi
    if ! printf '%s\n' "$indirectly_lost" | grep -Eq "$loss_pattern"; then
      harness_problem "$case_name: malformed or missing valgrind indirectly-lost count"
      return
    fi
    printf 'handshake: %s: valgrind definitely lost: %s; indirectly lost: %s\n' \
      "$case_name" "$definitely_lost" "$indirectly_lost"
    case "${definitely_lost%% *}" in
    *[1-9]*) valgrind_clean=0 ;;
    esac
    case "${indirectly_lost%% *}" in
    *[1-9]*) valgrind_clean=0 ;;
    esac
    if [ "$status" -eq 99 ]; then
      valgrind_clean=0
      printf 'handshake: %s: valgrind reported memory errors (log %s)\n' "$case_name" "$valgrind_log" >&2
    fi
    if [ "$valgrind_clean" -eq 0 ]; then
      printf 'handshake: %s: valgrind LEAK SUMMARY:\n' "$case_name"
      sed -n '/LEAK SUMMARY:/,/^$/p' "$valgrind_log" | sed 's/^/handshake:   /'
    fi
  fi

  local line_count
  line_count=$(wc -l <"$stdout_file")
  line_count=${line_count// /}
  if [ "$line_count" -ne 1 ]; then
    harness_problem "$case_name: expected one result line, got $line_count"
    [ -s "$stdout_file" ] && sed 's/^/handshake: stdout: /' "$stdout_file" >&2
    [ -s "$stderr_file" ] && sed 's/^/handshake: stderr: /' "$stderr_file" >&2
    return
  fi
  local line
  line=$(head -n 1 "$stdout_file")
  if [ -s "$stderr_file" ]; then
    printf '%s\n' "$line"
    printf 'handshake: %s wrote to stderr:\n' "$case_name" >&2
    sed 's/^/handshake: stderr: /' "$stderr_file" >&2
    case_failed=$((case_failed + 1))
    return
  fi
  if [ "$valgrind_clean" -eq 0 ]; then
    printf '%s\n' "$line"
    case_failed=$((case_failed + 1))
    return
  fi
  if [ "$status" -eq 0 ] && [ "$line" = "$case_name ok" ]; then
    printf '%s\n' "$line"
    case_passed=$((case_passed + 1))
    return
  fi
  if [ "$status" -eq 1 ]; then
    case $line in
    "$case_name FAIL: "*)
      printf '%s\n' "$line"
      case_failed=$((case_failed + 1))
      return
      ;;
    esac
  fi
  harness_problem "$case_name: exit $status with result line '$line'"
}

fixture_ext_hex="706565722d6578742d7061796c6f6164"

if [ "$filter_set" -eq 0 ] || [ "$filter" = H1 ]; then
  if start_peer H1 --cert "$server_cert" --key "$server_key" --alpn h2 \
    --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256; then
    p1=$last_peer_port
    invoke_case H1 --ca "$ca_cert" --peer-port "$p1" --fixture-ext "$fixture_ext_hex"
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H2 ]; then
  if start_peer H2 --cert "$server_cert" --key "$server_key" --alpn h2 \
    --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256; then
    p1=$last_peer_port
    invoke_case H2 --ca "$ca_cert" --peer-port "$p1" --fixture-ext "$fixture_ext_hex"
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H3 ]; then
  if start_peer H3a --cert "$server_cert" --key "$server_key" --alpn h2 \
    --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256 \
    --keylog "$tmp/keylog-h3-a.txt"; then
    p1=$last_peer_port
    if start_peer H3b --cert "$server_cert" --key "$server_key" --alpn h2 \
      --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256 \
      --keylog "$tmp/keylog-h3-b.txt"; then
      p2=$last_peer_port
      invoke_case H3 --ca "$ca_cert" --peer-port "$p1" --peer-port-2 "$p2" \
        --keylog "$tmp/keylog-h3-a.txt" --keylog-alt "$tmp/keylog-h3-b.txt" \
        --fixture-ext "$fixture_ext_hex"
    fi
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H4 ]; then
  if start_peer H4a --cert "$server_cert" --key "$server_key" --alpn h2 \
    --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256 \
    --keylog "$tmp/keylog-a.txt"; then
    p1=$last_peer_port
    if start_peer H4b --cert "$server_cert" --key "$server_key" --alpn h2 \
      --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_256_GCM_SHA384 \
      --keylog "$tmp/keylog-b.txt"; then
      p2=$last_peer_port
      invoke_case H4 --ca "$ca_cert" --peer-port "$p1" --peer-port-2 "$p2" \
        --keylog "$tmp/keylog-a.txt" --keylog-alt "$tmp/keylog-b.txt"
    fi
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H5 ]; then
  if start_peer H5 --cert "$server_cert" --key "$server_key" --alpn h2 \
    --ext-payload "$fixture_ext_hex" \
    --ciphers TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256; then
    p1=$last_peer_port
    invoke_case H5 --ca "$ca_cert" --peer-port "$p1"
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H6 ]; then
  if start_peer H6a --cert "$server_cert" --key "$server_key" --alpn h2 \
    --ext-payload "$fixture_ext_hex" \
    --ciphers TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256; then
    p1=$last_peer_port
    if start_peer H6b --cert "$server_cert" --key "$server_key" --alpn h2 \
      --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_256_GCM_SHA384; then
      p2=$last_peer_port
      invoke_case H6 --ca "$ca_cert" --peer-port "$p1" --peer-port-2 "$p2"
    fi
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H7 ]; then
  if start_peer H7 --cert "$server_cert" --key "$server_key" --alpn h2 \
    --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256; then
    p1=$last_peer_port
    invoke_case H7 --ca "$ca_cert" --peer-port "$p1" --fixture-ext "$fixture_ext_hex"
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H8 ]; then
  if start_peer H8 --cert "$server_cert" --key "$server_key" --alpn h2 \
    --ext-payload "" --ciphers TLS_AES_128_GCM_SHA256; then
    p1=$last_peer_port
    invoke_case H8 --ca "$ca_cert" --peer-port "$p1"
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H10 ]; then
  invoke_case H10 --ca "$ca_cert"
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H11 ]; then
  if start_peer H11a --cert "$server_cert" --key "$server_key" \
    --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256; then
    p1=$last_peer_port
    if start_peer H11b --cert "$server_cert" --key "$server_key" --alpn h2 \
      --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256; then
      p2=$last_peer_port
      invoke_case H11 --ca "$ca_cert" --peer-port "$p1" --peer-port-2 "$p2"
    fi
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H12 ]; then
  if start_peer H12-trusted --cert "$server_cert" --key "$server_key" --alpn h2 \
    --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256; then
    trusted_port=$last_peer_port
    if start_peer H12-untrusted --cert "$bad_server_cert" --key "$bad_server_key" --alpn h2 \
      --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256; then
      untrusted_port=$last_peer_port
      if start_peer H12-tls12 --cert "$server_cert" --key "$server_key" --fake-tls12; then
        tls12_port=$last_peer_port
        if capture_reference_alert untrusted "$untrusted_port" localhost; then
          untrusted_alert=$last_ref_alert
          if capture_reference_alert hostname "$trusted_port" other.example; then
            hostname_alert=$last_ref_alert
            invoke_case H12 --ca "$ca_cert" --peer-port "$trusted_port" \
              --peer-port-untrusted "$untrusted_port" --peer-port-tls12 "$tls12_port" \
              --untrusted-alert "$untrusted_alert" --hostname-alert "$hostname_alert"
          fi
        fi
      fi
    fi
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H13 ]; then
  if start_peer H13 --cert "$server_cert" --key "$server_key" --alpn h2 \
    --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256 \
    --require-client-cert "$client_ca"; then
    p1=$last_peer_port
    invoke_case H13 --ca "$ca_cert" --peer-port "$p1" \
      --client-cert "$client_cert" --client-key "$client_key" \
      --other-key "$client_other_key" --bad-cert "$client_bad_cert" --bad-key "$client_bad_key"
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H14 ]; then
  if start_peer H14 --cert "$server_cert" --key "$server_key" --alpn h2 \
    --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256; then
    p1=$last_peer_port
    invoke_case H14 --ca "$ca_cert" --peer-port "$p1"
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H15 ]; then
  if start_peer H15 --cert "$server_cert" --key "$server_key" --alpn h2 \
    --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256; then
    p1=$last_peer_port
    invoke_case H15 --ca "$ca_cert" --peer-port "$p1"
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H16 ]; then
  if start_peer H16-abort --cert "$server_cert" --key "$server_key" --alpn h2 \
    --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256; then
    p1=$last_peer_port
    if start_peer H16-control --cert "$server_cert" --key "$server_key" --alpn h2 \
      --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256; then
      p2=$last_peer_port
      if start_peer H16-untrusted --cert "$bad_server_cert" --key "$bad_server_key" --alpn h2 \
        --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256; then
        p3=$last_peer_port
        invoke_case H16 --ca "$ca_cert" --peer-port "$p1" --peer-port-2 "$p2" \
          --peer-port-untrusted "$p3" --bad-cert "$client_bad_cert" --client-key "$client_key"
      fi
    fi
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H18 ]; then
  if start_peer H18 --cert "$server_cert" --key "$server_key" \
    --alpn-force http/1.1 --ext-payload "$fixture_ext_hex" \
    --ciphers TLS_AES_128_GCM_SHA256; then
    p1=$last_peer_port
    invoke_case H18 --ca "$ca_cert" --peer-port "$p1"
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H19 ]; then
  if start_peer H19 --mode client --ca "$ca_cert" --cert "$temp_client_cert" \
    --key "$temp_client_key" --alpn-offer "http/1.1,h2" \
    --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256; then
    p1=$last_peer_port
    invoke_case H19 --ca "$ca_cert" --server-cert "$server_cert" --server-key "$server_key" \
      --peer-port "$p1" --fixture-ext "$fixture_ext_hex"
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H20 ]; then
  if start_peer H20 --mode client --ca "$ca_cert" --cert "$temp_client_cert" \
    --key "$temp_client_key" --alpn-offer "http/1.1,h2" \
    --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256; then
    p1=$last_peer_port
    invoke_case H20 --ca "$ca_cert" --server-cert "$server_cert" --server-key "$server_key" \
      --peer-port "$p1"
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H21 ]; then
  if start_peer H21a --mode client --ca "$ca_cert" --cert "$temp_client_cert" \
    --key "$temp_client_key" --alpn-offer "http/1.1,h2" --ext-payload "$fixture_ext_hex" \
    --ciphers TLS_AES_128_GCM_SHA256 --keylog "$tmp/keylog-h21-a.txt"; then
    p1=$last_peer_port
    if start_peer H21b --mode client --ca "$ca_cert" --cert "$temp_client_cert" \
      --key "$temp_client_key" --alpn-offer "http/1.1,h2" --ext-payload "$fixture_ext_hex" \
      --ciphers TLS_AES_128_GCM_SHA256 --keylog "$tmp/keylog-h21-b.txt"; then
      p2=$last_peer_port
      invoke_case H21 --ca "$ca_cert" --server-cert "$server_cert" --server-key "$server_key" \
        --peer-port "$p1" --peer-port-2 "$p2" \
        --keylog "$tmp/keylog-h21-a.txt" --keylog-alt "$tmp/keylog-h21-b.txt" \
        --fixture-ext "$fixture_ext_hex"
    fi
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H22 ]; then
  if start_peer H22a --mode client --ca "$ca_cert" --cert "$temp_client_cert" \
    --key "$temp_client_key" --alpn-offer h2 --ext-payload "$fixture_ext_hex" \
    --ciphers TLS_AES_128_GCM_SHA256 --keylog "$tmp/keylog-h22-a.txt"; then
    p1=$last_peer_port
    if start_peer H22b --mode client --ca "$ca_cert" --cert "$temp_client_cert" \
      --key "$temp_client_key" --alpn-offer h2 --ext-payload "$fixture_ext_hex" \
      --ciphers TLS_AES_256_GCM_SHA384 --keylog "$tmp/keylog-h22-b.txt"; then
      p2=$last_peer_port
      invoke_case H22 --ca "$ca_cert" --server-cert "$server_cert" --server-key "$server_key" \
        --peer-port "$p1" --peer-port-2 "$p2" \
        --keylog "$tmp/keylog-h22-a.txt" --keylog-alt "$tmp/keylog-h22-b.txt"
    fi
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H23 ]; then
  if start_peer H23a --mode client --ca "$ca_cert" --cert "$temp_client_cert" \
    --key "$temp_client_key" --alpn-offer h2 --ext-payload "$fixture_ext_hex" \
    --ciphers TLS_AES_128_GCM_SHA256; then
    p1=$last_peer_port
    if start_peer H23b --mode client --ca "$ca_cert" --cert "$temp_client_cert" \
      --key "$temp_client_key" --alpn-offer h2 --ext-payload "" \
      --ciphers TLS_AES_128_GCM_SHA256; then
      p2=$last_peer_port
      invoke_case H23 --ca "$ca_cert" --server-cert "$server_cert" --server-key "$server_key" \
        --peer-port "$p1" --peer-port-2 "$p2" --fixture-ext "$fixture_ext_hex"
    fi
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H24 ]; then
  if start_peer H24a --mode client --ca "$ca_cert" --cert "$temp_client_cert" \
    --key "$temp_client_key" --alpn-offer http/1.1 \
    --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256; then
    p1=$last_peer_port
    if start_peer H24b --mode client --ca "$ca_cert" --cert "$temp_client_cert" \
      --key "$temp_client_key" --alpn-offer "" \
      --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256; then
      p2=$last_peer_port
      if start_peer H24d --mode client --ca "$ca_cert" --cert "$temp_client_cert" \
        --key "$temp_client_key" --alpn-offer h2 \
        --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256; then
        p3=$last_peer_port
        invoke_case H24 --ca "$ca_cert" --server-cert "$server_cert" --server-key "$server_key" \
          --peer-port "$p1" --peer-port-2 "$p2" --peer-port-3 "$p3"
      fi
    fi
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H25 ]; then
  if capture_reference_server_alert H25-ref-missing "$ca_cert"; then
    missing_client_alert=$last_ref_alert
    if capture_reference_server_alert H25-ref-untrusted "$ca_cert" \
      --cert "$client_cert" --key "$client_key"; then
      untrusted_client_alert=$last_ref_alert
      if start_peer H25a --mode client --ca "$ca_cert" \
        --alpn-offer h2 --ext-payload "$fixture_ext_hex" \
        --ciphers TLS_AES_128_GCM_SHA256; then
        p1=$last_peer_port
        if start_peer H25b --mode client --ca "$ca_cert" --cert "$client_cert" \
          --key "$client_key" --alpn-offer h2 --ext-payload "$fixture_ext_hex" \
          --ciphers TLS_AES_128_GCM_SHA256; then
          p2=$last_peer_port
          if start_peer H25c --mode client --ca "$ca_cert" --cert "$temp_client_cert" \
            --key "$temp_client_key" --alpn-offer h2 --ext-payload "$fixture_ext_hex" \
            --ciphers TLS_AES_128_GCM_SHA256; then
            p3=$last_peer_port
            invoke_case H25 --ca "$ca_cert" --server-cert "$server_cert" \
              --server-key "$server_key" --peer-port "$p1" --peer-port-2 "$p2" \
              --peer-port-3 "$p3" --peer-cert-required-alert "$missing_client_alert" \
              --client-untrusted-alert "$untrusted_client_alert"
          fi
        fi
      fi
    fi
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H26 ]; then
  if start_peer H26 --mode client --ca "$ca_cert" --cert "$temp_client_cert" \
    --key "$temp_client_key" --alpn-offer h2 --ext-payload "$fixture_ext_hex" \
    --ciphers TLS_AES_128_GCM_SHA256; then
    p1=$last_peer_port
    if start_peer H26-server --cert "$server_cert" --key "$server_key" --alpn h2 \
      --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256; then
      p2=$last_peer_port
      invoke_case H26 --ca "$ca_cert" --server-cert "$server_cert" --server-key "$server_key" \
        --server-bad-cert "$server_bad_cert" --server-bad-key "$server_bad_key" \
        --other-key "$client_other_key" --client-cert "$temp_client_cert" \
        --client-key "$temp_client_key" --peer-port "$p1" --peer-port-2 "$p2"
    fi
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H27 ]; then
  if start_peer H27 --mode client --ca "$ca_cert" --cert "$temp_client_cert" \
    --key "$temp_client_key" --alpn-offer h2 --ext-payload "$fixture_ext_hex" \
    --ciphers TLS_AES_128_GCM_SHA256; then
    p1=$last_peer_port
    invoke_case H27 --ca "$ca_cert" --server-cert "$server_cert" --server-key "$server_key" \
      --peer-port "$p1"
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H28 ]; then
  if start_peer H28 --mode client --ca "$ca_cert" --cert "$temp_client_cert" \
    --key "$temp_client_key" --alpn-offer h2 --ext-payload "$fixture_ext_hex" \
    --ciphers TLS_AES_128_GCM_SHA256; then
    p1=$last_peer_port
    invoke_case H28 --ca "$ca_cert" --server-cert "$server_cert" --server-key "$server_key" \
      --peer-port "$p1"
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H29 ]; then
  if start_peer H29-abort --mode client --ca "$ca_cert" --cert "$temp_client_cert" \
    --key "$temp_client_key" --alpn-offer h2 --ext-payload "$fixture_ext_hex" \
    --ciphers TLS_AES_128_GCM_SHA256; then
    p1=$last_peer_port
    if start_peer H29-control --mode client --ca "$ca_cert" --cert "$temp_client_cert" \
      --key "$temp_client_key" --alpn-offer h2 --ext-payload "$fixture_ext_hex" \
      --ciphers TLS_AES_128_GCM_SHA256; then
      p2=$last_peer_port
      invoke_case H29 --ca "$ca_cert" --server-cert "$server_cert" --server-key "$server_key" \
        --server-bad-cert "$server_bad_cert" --peer-port "$p1" --peer-port-2 "$p2"
    fi
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H30 ]; then
  if start_peer H30 --cert "$server_cert" --key "$server_key" --alpn h2 \
    --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256 --strip-ext39; then
    p1=$last_peer_port
    if start_peer H30-present --cert "$server_cert" --key "$server_key" --alpn h2 \
      --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256; then
      p2=$last_peer_port
      if start_peer H30-empty --cert "$server_cert" --key "$server_key" --alpn h2 \
        --ext-payload "" --ciphers TLS_AES_128_GCM_SHA256; then
        p3=$last_peer_port
        invoke_case H30 --ca "$ca_cert" --peer-port "$p1" --peer-port-2 "$p2" \
          --peer-port-3 "$p3" --fixture-ext "$fixture_ext_hex"
      fi
    fi
  fi
  stop_peers
fi

if [ "$filter_set" -eq 0 ] || [ "$filter" = H31 ]; then
  if start_peer H31 --cert "$ip_server_cert" --key "$ip_server_key" --alpn h2 \
    --ext-payload "$fixture_ext_hex" --ciphers TLS_AES_128_GCM_SHA256; then
    p1=$last_peer_port
    if capture_reference_alert IP-mismatch "$p1" 127.0.0.2; then
      ip_mismatch_alert=$last_ref_alert
      invoke_case H31 --ca "$ca_cert" --peer-port "$p1" --hostname-alert "$ip_mismatch_alert"
    fi
  fi
  stop_peers
fi

if [ "$filter_set" -eq 1 ]; then
  printf 'handshake: %d case(s), %d passed, %d failed, %d harness error(s); filtered case %s\n' \
    "$cases" "$case_passed" "$case_failed" "$harness_errors" "$filter"
else
  printf 'handshake: %d case(s), %d passed, %d failed, %d harness error(s)\n' \
    "$cases" "$case_passed" "$case_failed" "$harness_errors"
fi

if [ "$harness_errors" -gt 0 ]; then
  exit 2
fi
if [ "$case_failed" -gt 0 ]; then
  exit 1
fi
exit 0
