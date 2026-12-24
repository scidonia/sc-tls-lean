#!/usr/bin/env bash
#
# The server-mode TLS record session conformance runner.
#
# Generates fresh credentials under a temporary directory, builds the independent OpenSSL client peer
# fixture, launches one driver invocation per case with a loopback readiness file, starts the peer
# connections in the case's order, and checks the driver's single result line, the peer's structured
# observations, and any case evidence file. With --valgrind the driver runs under memcheck and
# requires zero definite and indirect leaks. The V13-import case also compiles
# tests/server/ImportCheck.lean.
#
# Usage:
#   tests/server/run.sh                         all V1-V14 cases
#   tests/server/run.sh --case V4-records       one named case
#   tests/server/run.sh --case V12-reuse --valgrind
#   tests/server/run.sh --case V14-concurrent    concurrent shared-context case with thread evidence
#   tests/server/run.sh --valgrind              all V cases under memcheck
#
# Exit status: 0 every selected case passed; 1 a case failed; 2 the harness could not run.

set -u -o pipefail
export LC_ALL=C

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd) || {
  printf 'server: cannot resolve the script directory\n' >&2
  exit 2
}
root=$(CDPATH='' cd -- "$here/../.." && pwd) || {
  printf 'server: cannot resolve the repository root\n' >&2
  exit 2
}

binary="$root/.lake/build/bin/tls-server-contract"
peer_source="$root/fixtures/server/peer.c"
import_check="$root/tests/server/ImportCheck.lean"

filter=""
filter_set=0
use_valgrind=0
while [ "$#" -gt 0 ]; do
  case $1 in
  --case)
    if [ "$#" -lt 2 ]; then
      printf 'server: --case needs a case name\n' >&2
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
    printf 'server: unknown argument %s\n' "$1" >&2
    exit 2
    ;;
  esac
done

if [ "$filter_set" -eq 1 ]; then
  case $filter in
  V1-setup-path | V1-cert-load | V1-key-load | V1-key-check | V1-trust | \
    V2-preference | V2-no-common | V2-allow-none | V2-require-missing | V2-present-empty | \
    V2-malformed | V3-trusted | V3-missing | V3-untrusted | V3-expired | V3-not-yet-valid | \
    V3-tampered | V3-malformed | V4-records | V5-chunked | V6-close | \
    V6-write-after-shutdown | V6-truncated | V6-shutdown-incomplete | V6-write-after-peer-close | \
    V7-keyupdate | V8-tickets | V9-tls12 | V9-malformed-hello | V10-accessors | V11-released | \
    V12-reuse | V13-import | V14-concurrent) ;;
  *)
    printf 'server: unknown case %s\n' "$filter" >&2
    exit 2
    ;;
  esac
fi

for tool in cp openssl mktemp timeout cat sed wc head grep chmod dd od tr awk sleep rm; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'server: %s is not on PATH\n' "$tool" >&2
    exit 2
  fi
done
if ! command -v "${CC:-cc}" >/dev/null 2>&1; then
  printf 'server: no C compiler on PATH\n' >&2
  exit 2
fi
if [ "$use_valgrind" -eq 1 ] && ! command -v valgrind >/dev/null 2>&1; then
  printf 'server: valgrind is not on PATH\n' >&2
  exit 2
fi
if [ ! -x "$binary" ]; then
  printf 'server: %s is missing or not executable; build the tls-server-contract executable first\n' "$binary" >&2
  exit 2
fi
if [ ! -f "$peer_source" ]; then
  printf 'server: the peer fixture %s is missing\n' "$peer_source" >&2
  exit 2
fi
if [ ! -f "$import_check" ]; then
  printf 'server: the import check %s is missing\n' "$import_check" >&2
  exit 2
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sc-tls-server.XXXXXX") || {
  printf 'server: cannot create a temporary directory\n' >&2
  exit 2
}

cases=0
case_passed=0
case_failed=0
harness_errors=0

driver_pid=""
driver_stdout=""
driver_stderr=""
driver_valgrind_log=""
driver_use_absent_store=0
current_case=""
current_port=""
case_aborted=0
case_reasons=()

peer_pids=()
peer_outputs=()
peer_errors=()
peer_labels=()
peer_done=()

harness_problem() {
  harness_errors=$((harness_errors + 1))
  printf 'server: %s\n' "$1" >&2
}

case_problem() {
  case_reasons+=("$1")
}

stop_one_pid() {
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
  local index
  for ((index = 0; index < ${#peer_pids[@]}; index++)); do
    if [ "${peer_done[$index]}" -eq 0 ]; then
      stop_one_pid "${peer_pids[$index]}"
      peer_done[$index]=1
    fi
  done
}

cleanup() {
  local status=$?
  trap - EXIT INT TERM
  if [ -n "${driver_pid:-}" ]; then
    stop_one_pid "$driver_pid"
  fi
  stop_peers
  if [ -n "${tmp:-}" ] && [ -d "$tmp" ]; then
    chmod -R u+rwX "$tmp" 2>/dev/null || true
    if ! rm -rf "$tmp"; then
      printf 'server: could not remove the temporary directory %s; it is retained\n' "$tmp" >&2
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
    -subj "/CN=sc-tls server CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" >"$dir/ca.log" 2>&1; then
    printf 'server: could not generate the trusted CA\n' >&2
    return 1
  fi
  printf '%s\n' \
    'basicConstraints=critical,CA:FALSE' \
    'keyUsage=critical,digitalSignature,keyEncipherment' \
    'extendedKeyUsage=serverAuth' \
    'subjectAltName=DNS:localhost' >"$dir/server.ext"
  if ! openssl req -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/server.key" -out "$dir/server.csr" -subj "/CN=localhost" >"$dir/server.log" 2>&1 ||
    ! openssl x509 -req -in "$dir/server.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
      -CAcreateserial -out "$dir/server.crt" -days 2 -sha256 \
      -extfile "$dir/server.ext" >>"$dir/server.log" 2>&1; then
    printf 'server: could not generate the server leaf\n' >&2
    return 1
  fi
  if ! openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
    -out "$dir/server-other.key" >"$dir/server-other.log" 2>&1; then
    printf 'server: could not generate the other server key\n' >&2
    return 1
  fi
  printf '%s\n' \
    'basicConstraints=critical,CA:FALSE' \
    'keyUsage=critical,digitalSignature,keyEncipherment' \
    'extendedKeyUsage=clientAuth' >"$dir/client.ext"
  if ! openssl req -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/client.key" -out "$dir/client.csr" -subj "/CN=client/O=Trusted" >"$dir/client.log" 2>&1 ||
    ! openssl x509 -req -in "$dir/client.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
      -CAcreateserial -out "$dir/client.crt" -days 2 -sha256 \
      -extfile "$dir/client.ext" >>"$dir/client.log" 2>&1; then
    printf 'server: could not generate the trusted client identity\n' >&2
    return 1
  fi
  if ! openssl req -x509 -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/untrusted-ca.key" -out "$dir/untrusted-ca.crt" -days 2 \
    -subj "/CN=sc-tls untrusted CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" >"$dir/untrusted-ca.log" 2>&1; then
    printf 'server: could not generate the untrusted CA\n' >&2
    return 1
  fi
  if ! openssl req -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/untrusted-client.key" -out "$dir/untrusted-client.csr" \
    -subj "/CN=client/O=Untrusted" >"$dir/untrusted-client.log" 2>&1 ||
    ! openssl x509 -req -in "$dir/untrusted-client.csr" -CA "$dir/untrusted-ca.crt" \
      -CAkey "$dir/untrusted-ca.key" -CAcreateserial -out "$dir/untrusted-client.crt" \
      -days 2 -sha256 -extfile "$dir/client.ext" >>"$dir/untrusted-client.log" 2>&1; then
    printf 'server: could not generate the untrusted client identity\n' >&2
    return 1
  fi
  if ! openssl req -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/expired.key" -out "$dir/expired.csr" -subj "/CN=client/O=Expired" \
    >"$dir/expired.log" 2>&1 ||
    ! openssl x509 -req -in "$dir/expired.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
      -CAcreateserial -out "$dir/expired.crt" -not_before 20200101000000Z \
      -not_after 20200102000000Z -sha256 -extfile "$dir/client.ext" >>"$dir/expired.log" 2>&1; then
    printf 'server: could not generate the expired client identity\n' >&2
    return 1
  fi
  if ! openssl req -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/future.key" -out "$dir/future.csr" -subj "/CN=client/O=Future" \
    >"$dir/future.log" 2>&1 ||
    ! openssl x509 -req -in "$dir/future.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
      -CAcreateserial -out "$dir/future.crt" -not_before 20350101000000Z \
      -not_after 20350102000000Z -sha256 -extfile "$dir/client.ext" >>"$dir/future.log" 2>&1; then
    printf 'server: could not generate the not-yet-valid client identity\n' >&2
    return 1
  fi
  if ! openssl x509 -in "$dir/client.crt" -outform DER -out "$dir/tampered.der" \
    >"$dir/tampered.log" 2>&1; then
    printf 'server: could not convert the client certificate to DER\n' >&2
    return 1
  fi
  local size last flipped
  size=$(wc -c <"$dir/tampered.der")
  last=$(tail -c 1 "$dir/tampered.der" | od -An -tu1 | tr -d ' ')
  flipped=$(((last ^ 1) & 255))
  printf '%b' "$(printf '\\%03o' "$flipped")" |
    dd of="$dir/tampered.der" bs=1 seek=$((size - 1)) conv=notrunc status=none 2>>"$dir/tampered.log"
  if ! openssl x509 -inform DER -in "$dir/tampered.der" -out "$dir/client-tampered.crt" \
    >>"$dir/tampered.log" 2>&1; then
    printf 'server: could not convert the tampered client certificate to PEM\n' >&2
    return 1
  fi
  printf '%s\n' \
    'basicConstraints=critical,CA:FALSE' \
    'keyUsage=critical,digitalSignature' \
    'extendedKeyUsage=clientAuth' \
    '1.2.3.4.5.6.7=critical,DER:0500' >"$dir/malformed-client.ext"
  if ! openssl req -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/malformed-client.key" -out "$dir/malformed-client.csr" \
    -subj "/CN=client/O=Malformed" >"$dir/malformed-client.log" 2>&1 ||
    ! openssl x509 -req -in "$dir/malformed-client.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
      -CAcreateserial -out "$dir/malformed-client.crt" -days 2 -sha256 \
      -extfile "$dir/malformed-client.ext" >>"$dir/malformed-client.log" 2>&1; then
    printf 'server: could not generate the malformed client identity\n' >&2
    return 1
  fi
  printf 'not a PEM server certificate\n' >"$dir/server-bad.crt"
  printf 'not a PEM server key\n' >"$dir/server-bad.key"
  printf 'not a PEM certificate authority\n' >"$dir/ca-unusable.crt"
  cp "$dir/server.crt" "$dir/server-unreadable.crt"
  cp "$dir/server.key" "$dir/server-unreadable.key"
  chmod 000 "$dir/server-unreadable.crt" "$dir/server-unreadable.key"
  return 0
}

if ! generate_credentials "$tmp"; then
  exit 2
fi

ca_cert="$tmp/ca.crt"
ca_absent="$tmp/ca-absent.crt"
ca_unusable="$tmp/ca-unusable.crt"
store_absent_file="$tmp/absent-store-file"
store_absent_dir="$tmp/absent-store-dir"
server_cert="$tmp/server.crt"
server_key="$tmp/server.key"
server_absent_cert="$tmp/server-absent.crt"
server_absent_key="$tmp/server-absent.key"
server_unreadable_cert="$tmp/server-unreadable.crt"
server_unreadable_key="$tmp/server-unreadable.key"
server_other_key="$tmp/server-other.key"
server_bad_cert="$tmp/server-bad.crt"
server_bad_key="$tmp/server-bad.key"
client_cert="$tmp/client.crt"
client_key="$tmp/client.key"
untrusted_client_cert="$tmp/untrusted-client.crt"
untrusted_client_key="$tmp/untrusted-client.key"
expired_client_cert="$tmp/expired.crt"
expired_client_key="$tmp/expired.key"
future_client_cert="$tmp/future.crt"
future_client_key="$tmp/future.key"
tampered_client_cert="$tmp/client-tampered.crt"
malformed_client_cert="$tmp/malformed-client.crt"
malformed_client_key="$tmp/malformed-client.key"

client_subject=$(openssl x509 -in "$client_cert" -noout -subject -nameopt RFC2253 |
  sed -n 's/^subject=//p' | head -n 1)
if [ -z "$client_subject" ]; then
  printf 'server: could not determine the trusted client subject\n' >&2
  exit 2
fi

# Expected alert codes measured on OpenSSL 3.5.8. The malformed client certificate carries an
# unsupported critical extension; the short ClientHello probe is a one-byte body.
v3_malformed_alert=46
v9_short_alert=50
v9_empty_alert=50
v9_sigalgs_alert=109

peer_binary="$tmp/peer"
if ! "${CC:-cc}" -O2 -Wall -Wextra -o "$peer_binary" "$peer_source" -lssl -lcrypto \
  >"$tmp/peer-build.log" 2>&1; then
  printf 'server: could not build the peer fixture\n' >&2
  sed 's/^/    /' "$tmp/peer-build.log" >&2
  exit 2
fi

common_driver_args=(
  --ca "$ca_cert"
  --ca-absent "$ca_absent"
  --ca-unusable "$ca_unusable"
  --server-cert "$server_cert"
  --server-key "$server_key"
  --server-absent-cert "$server_absent_cert"
  --server-absent-key "$server_absent_key"
  --server-unreadable-cert "$server_unreadable_cert"
  --server-unreadable-key "$server_unreadable_key"
  --other-key "$server_other_key"
  --bad-server-cert "$server_bad_cert"
  --bad-server-key "$server_bad_key"
  --client-subject "$client_subject"
)

reset_case() {
  driver_pid=""
  driver_stdout=""
  driver_stderr=""
  driver_valgrind_log=""
  current_port=""
  case_aborted=0
  case_reasons=()
  peer_pids=()
  peer_outputs=()
  peer_errors=()
  peer_labels=()
  peer_done=()
}

start_case_driver() {
  local case_name=$1
  shift
  reset_case
  current_case=$case_name
  cases=$((cases + 1))
  local ready_file="$tmp/ready-$case_name"
  rm -f "$ready_file"
  driver_stdout="$tmp/driver-$case_name.out"
  driver_stderr="$tmp/driver-$case_name.err"
  : >"$driver_stdout"
  : >"$driver_stderr"
  local cmd
  if [ "$use_valgrind" -eq 1 ]; then
    driver_valgrind_log="$tmp/valgrind-$case_name.log"
    cmd=(timeout 300 valgrind --tool=memcheck --leak-check=full \
      --show-leak-kinds=definite,indirect,possible \
      --errors-for-leak-kinds=definite,indirect \
      --error-exitcode=99 --num-callers=24 --log-file="$driver_valgrind_log" \
      "$binary" --case "$case_name" "${common_driver_args[@]}" "$@" --ready-file "$ready_file")
  else
    cmd=(timeout 120 "$binary" --case "$case_name" "${common_driver_args[@]}" "$@" --ready-file "$ready_file")
  fi
  if [ "$driver_use_absent_store" -eq 1 ]; then
    cmd=(env SSL_CERT_FILE="$store_absent_file" SSL_CERT_DIR="$store_absent_dir" "${cmd[@]}")
  fi
  driver_use_absent_store=0
  "${cmd[@]}" >"$driver_stdout" 2>"$driver_stderr" &
  driver_pid=$!
  local waited=0
  while :; do
    if [ -s "$ready_file" ]; then
      local line=""
      IFS= read -r line <"$ready_file" || true
      case $line in
      127.0.0.1:*)
        local port=${line#127.0.0.1:}
        case $port in
        '' | *[!0-9]*)
          harness_problem "$case_name: readiness port is not numeric: $port"
          case_aborted=1
          return 0
          ;;
        esac
        if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
          harness_problem "$case_name: readiness port is out of range: $port"
          case_aborted=1
          return 0
        fi
        local line_count
        line_count=$(wc -l <"$ready_file")
        line_count=${line_count// /}
        if [ "$line_count" -ne 1 ]; then
          harness_problem "$case_name: readiness file has $line_count lines"
          case_aborted=1
          return 0
        fi
        current_port=$port
        return 0
        ;;
      *)
        harness_problem "$case_name: malformed readiness line '$line'"
        case_aborted=1
        return 0
        ;;
      esac
    fi
    if ! kill -0 "$driver_pid" 2>/dev/null; then
      harness_problem "$case_name: driver exited before writing readiness"
      [ -s "$driver_stderr" ] && sed 's/^/server: driver stderr: /' "$driver_stderr" >&2
      case_aborted=1
      return 0
    fi
    if [ "$waited" -ge 200 ]; then
      harness_problem "$case_name: driver did not write readiness within 10s"
      case_aborted=1
      return 0
    fi
    sleep 0.05
    waited=$((waited + 1))
  done
}

peer_start() {
  local label=$1
  shift
  if [ "$case_aborted" -ne 0 ]; then
    return 0
  fi
  local index=${#peer_pids[@]}
  local out="$tmp/peer-$current_case-$index.out"
  local err="$tmp/peer-$current_case-$index.err"
  : >"$out"
  : >"$err"
  timeout 60 "$peer_binary" --connect "127.0.0.1:$current_port" "$@" >"$out" 2>"$err" &
  local pid=$!
  peer_pids+=("$pid")
  peer_outputs+=("$out")
  peer_errors+=("$err")
  peer_labels+=("$label")
  peer_done+=(0)
  local waited=0
  while :; do
    if grep -Fxq 'event=connected' "$out" 2>/dev/null; then
      return 0
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      wait "$pid" 2>/dev/null || true
      peer_done[$index]=1
      if [ -n "${driver_pid:-}" ] && ! kill -0 "$driver_pid" 2>/dev/null; then
        return 0
      fi
      harness_problem "$label: peer exited before connecting"
      [ -s "$err" ] && sed 's/^/server: peer stderr: /' "$err" >&2
      case_aborted=1
      return 0
    fi
    if [ "$waited" -ge 200 ]; then
      harness_problem "$label: peer did not connect within 10s"
      case_aborted=1
      return 0
    fi
    sleep 0.05
    waited=$((waited + 1))
  done
}

peer_wait_index() {
  local index=$1
  if [ "${peer_done[$index]}" -eq 1 ]; then
    return 0
  fi
  local status=0
  wait "${peer_pids[$index]}" || status=$?
  peer_done[$index]=1
  if [ "$status" -ne 0 ]; then
    harness_problem "${peer_labels[$index]}: peer exited $status"
    [ -s "${peer_errors[$index]}" ] && sed 's/^/server: peer stderr: /' "${peer_errors[$index]}" >&2
    return 1
  fi
  return 0
}

peer_wait_all() {
  local index
  for ((index = 0; index < ${#peer_pids[@]}; index++)); do
    peer_wait_index "$index" || true
  done
}

peer_require_kv() {
  local index=$1 key=$2 value=$3 what=$4
  local out=${peer_outputs[$index]}
  if [ ! -f "$out" ] || ! grep -Fxq "$key=$value" "$out"; then
    case_problem "$what: peer report lacks $key=$value"
  fi
}

peer_require_alert() {
  local index=$1 code=$2 what=$3
  peer_require_kv "$index" alert "$code" "$what"
}

peer_require_positive() {
  local index=$1 key=$2 what=$3
  local out=${peer_outputs[$index]}
  local value
  value=$(sed -n "s/^${key}=//p" "$out" | head -n 1)
  case $value in
  '' | *[!0-9]*)
    case_problem "$what: peer report $key=$value is not numeric"
    ;;
  *)
    if [ "$value" -le 0 ]; then
      case_problem "$what: peer report $key=$value is not positive"
    fi
    ;;
  esac
}

check_valgrind() {
  local case_name=$1
  local log=$2
  local status=$3
  valgrind_reason=""
  if [ "$use_valgrind" -eq 0 ]; then
    return 0
  fi
  if [ ! -f "$log" ]; then
    harness_problem "$case_name: valgrind wrote no log at $log"
    return 1
  fi
  local definitely_lost indirectly_lost
  definitely_lost=$(sed -n 's/.*definitely lost: *//p' "$log")
  indirectly_lost=$(sed -n 's/.*indirectly lost: *//p' "$log")
  local loss_pattern='^([0-9]+|[0-9]{1,3}(,[0-9]{3})+) bytes in ([0-9]+|[0-9]{1,3}(,[0-9]{3})+) blocks$'
  if ! printf '%s\n' "$definitely_lost" | grep -Eq "$loss_pattern"; then
    harness_problem "$case_name: malformed or missing valgrind definitely-lost count"
    return 1
  fi
  if ! printf '%s\n' "$indirectly_lost" | grep -Eq "$loss_pattern"; then
    harness_problem "$case_name: malformed or missing valgrind indirectly-lost count"
    return 1
  fi
  printf 'server: %s: valgrind definitely lost: %s; indirectly lost: %s\n' \
    "$case_name" "$definitely_lost" "$indirectly_lost"
  local clean=1
  case "${definitely_lost%% *}" in
  *[1-9]*) clean=0 ;;
  esac
  case "${indirectly_lost%% *}" in
  *[1-9]*) clean=0 ;;
  esac
  if [ "$status" -eq 99 ]; then
    clean=0
    printf 'server: %s: valgrind reported memory errors (log %s)\n' "$case_name" "$log" >&2
  fi
  if [ "$clean" -eq 0 ]; then
    valgrind_reason="valgrind reported memory errors or definite/indirect leaks"
    printf 'server: %s: valgrind LEAK SUMMARY:\n' "$case_name" >&2
    sed -n '/LEAK SUMMARY:/,/^$/p' "$log" | sed 's/^/server:   /' >&2
    return 1
  fi
  return 0
}

finish_case() {
  local case_name=$1
  local check_fn=${2:-}
  if [ "$case_aborted" -ne 0 ]; then
    if [ -n "${driver_pid:-}" ]; then
      stop_one_pid "$driver_pid"
    fi
    stop_peers
    reset_case
    return 0
  fi
  local status=0
  wait "$driver_pid" || status=$?
  driver_pid=""
  local reasons=()
  if [ "$status" -eq 124 ]; then
    harness_problem "$case_name: the invocation did not finish within its deadline"
    stop_peers
    reset_case
    return 0
  fi
  if [ "$status" -eq 126 ] || [ "$status" -eq 127 ]; then
    harness_problem "$case_name: could not launch $binary (exit $status)"
    stop_peers
    reset_case
    return 0
  fi
  if [ "$status" -eq 2 ]; then
    harness_problem "$case_name: the case runner rejected its arguments"
    stop_peers
    reset_case
    return 0
  fi
  local valgrind_reason=""
  if ! check_valgrind "$case_name" "$driver_valgrind_log" "$status"; then
    if [ -n "$valgrind_reason" ]; then
      reasons+=("$valgrind_reason")
    else
      stop_peers
      reset_case
      return 0
    fi
  fi
  local line_count
  line_count=$(wc -l <"$driver_stdout")
  line_count=${line_count// /}
  if [ "$line_count" -ne 1 ]; then
    harness_problem "$case_name: expected one result line, got $line_count"
    [ -s "$driver_stdout" ] && sed 's/^/server: stdout: /' "$driver_stdout" >&2
    [ -s "$driver_stderr" ] && sed 's/^/server: stderr: /' "$driver_stderr" >&2
    stop_peers
    reset_case
    return 0
  fi
  local line
  line=$(head -n 1 "$driver_stdout")
  if [ -s "$driver_stderr" ]; then
    reasons+=("driver wrote to stderr: $(head -n 1 "$driver_stderr")")
  fi
  if [ "$status" -eq 0 ] && [ "$line" = "$case_name ok" ]; then
    :
  elif [ "$status" -eq 1 ]; then
    case $line in
    "$case_name FAIL: "*) reasons+=("$line") ;;
    *) harness_problem "$case_name: exit 1 with result line '$line'" ;;
    esac
  elif [ "$status" -eq 99 ]; then
    case $line in
    "$case_name FAIL: "*) reasons+=("$line") ;;
    "$case_name ok") reasons+=("valgrind reported memory errors") ;;
    *) harness_problem "$case_name: exit 99 with result line '$line'" ;;
    esac
  else
    harness_problem "$case_name: exit $status with result line '$line'"
  fi
  local harness_before=$harness_errors
  peer_wait_all
  if [ "$harness_errors" -gt "$harness_before" ]; then
    reset_case
    return 0
  fi
  if [ -n "$check_fn" ]; then
    "$check_fn"
  fi
  local index
  for ((index = 0; index < ${#case_reasons[@]}; index++)); do
    reasons+=("${case_reasons[$index]}")
  done
  if [ "${#reasons[@]}" -gt 0 ]; then
    local joined=""
    for reason in "${reasons[@]}"; do
      if [ -z "$joined" ]; then joined=$reason; else joined="$joined; $reason"; fi
    done
    printf '%s FAIL: %s\n' "$case_name" "$joined"
    case_failed=$((case_failed + 1))
  else
    printf '%s\n' "$line"
    case_passed=$((case_passed + 1))
  fi
  reset_case
}

# ---- Peer report checks ----

check_V1_setup_path() {
  local index
  for ((index = 1; index <= 12; index++)); do
    peer_require_kv 0 "conn${index}_bytes" 0 "V1-setup-path refusal $index"
  done
  peer_require_kv 1 handshake complete "V1-setup-path complete-pair control"
  peer_require_kv 1 alpn h2 "V1-setup-path complete-pair control"
  peer_require_kv 1 received_shutdown 1 "V1-setup-path complete-pair control"
  peer_require_kv 2 handshake complete "V1-setup-path client-auth control"
  peer_require_kv 2 alpn h2 "V1-setup-path client-auth control"
  peer_require_kv 2 received_shutdown 1 "V1-setup-path client-auth control"
}

check_V1_cert_load() {
  local index
  for ((index = 1; index <= 3; index++)); do
    peer_require_kv 0 "conn${index}_bytes" 0 "V1-cert-load refusal $index"
  done
  peer_require_kv 1 handshake complete "V1-cert-load control"
  peer_require_kv 1 alpn h2 "V1-cert-load control"
  peer_require_kv 1 received_shutdown 1 "V1-cert-load control"
}

check_V1_key_load() {
  local index
  for ((index = 1; index <= 3; index++)); do
    peer_require_kv 0 "conn${index}_bytes" 0 "V1-key-load refusal $index"
  done
  peer_require_kv 1 handshake complete "V1-key-load control"
  peer_require_kv 1 alpn h2 "V1-key-load control"
  peer_require_kv 1 received_shutdown 1 "V1-key-load control"
}

check_V1_key_check() {
  peer_require_kv 0 conn1_bytes 0 "V1-key-check refusal"
  peer_require_kv 1 handshake complete "V1-key-check control"
  peer_require_kv 1 alpn h2 "V1-key-check control"
  peer_require_kv 1 received_shutdown 1 "V1-key-check control"
}

check_V1_trust() {
  local index
  for ((index = 1; index <= 3; index++)); do
    peer_require_kv 0 "conn${index}_bytes" 0 "V1-trust refusal $index"
  done
  peer_require_kv 1 handshake complete "V1-trust client-auth control"
  peer_require_kv 1 alpn h2 "V1-trust client-auth control"
  peer_require_kv 1 server_subject CN=localhost "V1-trust client-auth control"
  peer_require_kv 1 received_shutdown 1 "V1-trust client-auth control"
  peer_require_kv 2 handshake complete "V1-trust no-client-auth control"
  peer_require_kv 2 received_shutdown 1 "V1-trust no-client-auth control"
}

check_V2_preference() {
  peer_require_kv 0 handshake complete "V2-preference h2 first"
  peer_require_kv 0 alpn h2 "V2-preference h2 first"
  peer_require_kv 1 handshake complete "V2-preference http/1.1 first"
  peer_require_kv 1 alpn http/1.1 "V2-preference http/1.1 first"
  peer_require_kv 2 handshake complete "V2-preference spdy/3 first"
  peer_require_kv 2 alpn spdy/3 "V2-preference spdy/3 first"
  local index
  for index in 0 1 2; do
    peer_require_kv "$index" server_subject CN=localhost "V2-preference server subject"
    peer_require_kv "$index" received_shutdown 1 "V2-preference clean close"
  done
}

check_V2_no_common() {
  peer_require_kv 0 handshake failed "V2-no-common refusal"
  peer_require_alert 0 120 "V2-no-common refusal"
  peer_require_kv 1 handshake complete "V2-no-common control"
  peer_require_kv 1 alpn h2 "V2-no-common control"
  peer_require_kv 1 received_shutdown 1 "V2-no-common control"
}

check_V2_allow_none() {
  peer_require_kv 0 handshake complete "V2-allow-none absent ALPN"
  peer_require_kv 0 alpn "" "V2-allow-none absent ALPN"
  peer_require_kv 0 received_shutdown 1 "V2-allow-none absent ALPN"
  peer_require_kv 1 handshake complete "V2-allow-none empty list absent ALPN"
  peer_require_kv 1 alpn "" "V2-allow-none empty list absent ALPN"
  peer_require_kv 1 received_shutdown 1 "V2-allow-none empty list absent ALPN"
  peer_require_kv 2 handshake failed "V2-allow-none empty list offered"
  peer_require_alert 2 120 "V2-allow-none empty list offered"
  peer_require_kv 3 handshake complete "V2-allow-none common control"
  peer_require_kv 3 alpn h2 "V2-allow-none common control"
  peer_require_kv 3 received_shutdown 1 "V2-allow-none common control"
}

check_V2_require_missing() {
  peer_require_kv 0 handshake failed "V2-require-missing refusal"
  peer_require_alert 0 120 "V2-require-missing refusal"
  peer_require_kv 1 handshake complete "V2-require-missing control"
  peer_require_kv 1 alpn h2 "V2-require-missing control"
  peer_require_kv 1 received_shutdown 1 "V2-require-missing control"
}

check_V2_present_empty() {
  peer_require_alert 0 50 "V2-present-empty zero-length allowNone"
  peer_require_kv 0 stream alert "V2-present-empty zero-length allowNone"
  peer_require_alert 1 120 "V2-present-empty zero-length require"
  peer_require_kv 1 stream alert "V2-present-empty zero-length require"
  peer_require_alert 2 50 "V2-present-empty empty-list allowNone"
  peer_require_kv 2 stream alert "V2-present-empty empty-list allowNone"
  peer_require_alert 3 120 "V2-present-empty empty-list require"
  peer_require_kv 3 stream alert "V2-present-empty empty-list require"
  peer_require_kv 4 handshake complete "V2-present-empty control"
  peer_require_kv 4 alpn h2 "V2-present-empty control"
}

check_V2_malformed() {
  peer_require_alert 0 50 "V2-malformed allowNone"
  peer_require_kv 0 stream alert "V2-malformed allowNone"
  peer_require_alert 1 50 "V2-malformed require"
  peer_require_kv 1 stream alert "V2-malformed require"
  peer_require_kv 2 handshake complete "V2-malformed control"
  peer_require_kv 2 alpn h2 "V2-malformed control"
}

check_V3_trusted() {
  peer_require_kv 0 handshake complete "V3-trusted"
  peer_require_kv 0 alpn h2 "V3-trusted"
  peer_require_kv 0 server_subject CN=localhost "V3-trusted"
  peer_require_kv 0 received_shutdown 1 "V3-trusted"
}

check_V3_refusal_pair() {
  local label=$1 alert=$2
  peer_require_alert 0 "$alert" "$label refusal"
  peer_require_kv 0 stream alert "$label refusal"
  peer_require_kv 1 handshake complete "$label trusted control"
  peer_require_kv 1 alpn h2 "$label trusted control"
  peer_require_kv 1 received_shutdown 1 "$label trusted control"
}

check_V3_missing() { check_V3_refusal_pair "V3-missing" 116; }
check_V3_untrusted() { check_V3_refusal_pair "V3-untrusted" 48; }
check_V3_expired() { check_V3_refusal_pair "V3-expired" 45; }
check_V3_not_yet_valid() { check_V3_refusal_pair "V3-not-yet-valid" 42; }
check_V3_tampered() { check_V3_refusal_pair "V3-tampered" 51; }
check_V3_malformed() { check_V3_refusal_pair "V3-malformed" "$v3_malformed_alert"; }

check_V4_records() {
  peer_require_kv 0 handshake complete "V4-records"
  peer_require_kv 0 alpn h2 "V4-records"
  peer_require_kv 0 sent_len 40000 "V4-records"
  peer_require_kv 0 echo_len 40000 "V4-records"
  peer_require_kv 0 echo_match 1 "V4-records"
  peer_require_kv 0 received_shutdown 1 "V4-records"
}

check_V5_chunked() {
  local index
  for index in 0 1; do
    peer_require_kv "$index" handshake complete "V5-chunked peer $index"
    peer_require_kv "$index" alpn h2 "V5-chunked peer $index"
    peer_require_kv "$index" sent_len 512 "V5-chunked peer $index"
    peer_require_kv "$index" echo_len 512 "V5-chunked peer $index"
    peer_require_kv "$index" echo_match 1 "V5-chunked peer $index"
    peer_require_kv "$index" received_shutdown 1 "V5-chunked peer $index"
  done
}

check_V6_close() {
  peer_require_kv 0 handshake complete "V6-close"
  peer_require_kv 0 trigger_ok 1 "V6-close trigger"
  peer_require_kv 0 sent_len 9 "V6-close"
  peer_require_kv 0 received_shutdown 1 "V6-close"
  peer_require_kv 0 sent_shutdown 1 "V6-close"
}

check_V6_write_after_shutdown() {
  peer_require_kv 0 handshake complete "V6-write-after-shutdown"
  peer_require_kv 0 received_hex 6265666f7265 "V6-write-after-shutdown"
  peer_require_kv 0 received_shutdown 1 "V6-write-after-shutdown"
}

check_V6_truncated() {
  peer_require_kv 0 handshake complete "V6-truncated"
  peer_require_kv 0 sent_shutdown 0 "V6-truncated"
  peer_require_kv 0 received_shutdown 0 "V6-truncated"
  peer_require_kv 0 stream abrupt "V6-truncated"
  peer_require_kv 1 handshake complete "V6-truncated clean-close control"
  peer_require_kv 1 alpn h2 "V6-truncated clean-close control"
  peer_require_kv 1 sent_shutdown 1 "V6-truncated clean-close control"
  peer_require_kv 1 received_shutdown 1 "V6-truncated clean-close control"
  peer_require_kv 1 stream closed "V6-truncated clean-close control"
  peer_require_kv 1 alert 0 "V6-truncated clean-close control"
}

check_V6_shutdown_incomplete() {
  peer_require_kv 0 conn1_bytes 0 "V6-shutdown-incomplete pre-handshake connection"
  peer_require_kv 1 handshake complete "V6-shutdown-incomplete control"
  peer_require_kv 1 alpn h2 "V6-shutdown-incomplete control"
  peer_require_kv 1 received_shutdown 1 "V6-shutdown-incomplete control"
}

check_V6_write_after_peer_close() {
  peer_require_kv 0 handshake complete "V6-write-after-peer-close"
  peer_require_kv 0 sent_shutdown 1 "V6-write-after-peer-close"
  peer_require_kv 0 received_hex 6c6174652d7772697465 "V6-write-after-peer-close"
  peer_require_kv 0 received_shutdown 1 "V6-write-after-peer-close"
}

check_V7_keyupdate() {
  local index
  for index in 0 1 2 3 4; do
    peer_require_kv "$index" handshake complete "V7-keyupdate peer $index"
    peer_require_kv "$index" alpn h2 "V7-keyupdate peer $index"
    peer_require_kv "$index" trigger_ok 1 "V7-keyupdate peer $index"
    peer_require_kv "$index" received_shutdown 1 "V7-keyupdate peer $index"
  done
  peer_require_kv 0 ku_sent not-requested "V7-keyupdate not-requested alone"
  peer_require_kv 0 received_hex 70726f6265 "V7-keyupdate not-requested alone"
  peer_require_kv 1 ku_sent requested "V7-keyupdate requested alone"
  peer_require_kv 1 received_hex 6162 "V7-keyupdate requested alone"
  peer_require_kv 2 ku_sent requested "V7-keyupdate requested with data"
  peer_require_kv 2 ku_data_hex 7061796c6f6164 "V7-keyupdate requested with data"
  peer_require_kv 2 received_hex 61636b "V7-keyupdate requested with data"
  peer_require_kv 3 ku_sent not-requested "V7-keyupdate not-requested with data"
  peer_require_kv 3 ku_data_hex 64617461 "V7-keyupdate not-requested with data"
  peer_require_kv 3 received_hex 61636b "V7-keyupdate not-requested with data"
  peer_require_kv 4 ku_sent requested "V7-keyupdate shutdown"
  peer_require_kv 4 received_hex "" "V7-keyupdate shutdown"
}

check_V8_tickets() {
  local prefix
  for prefix in conn1 conn2; do
    peer_require_kv 0 "${prefix}_handshake" complete "V8-tickets $prefix"
    peer_require_kv 0 "${prefix}_alpn" h2 "V8-tickets $prefix"
    peer_require_kv 0 "${prefix}_server_subject" CN=localhost "V8-tickets $prefix"
    peer_require_kv 0 "${prefix}_tickets_msg" 0 "V8-tickets $prefix"
    peer_require_kv 0 "${prefix}_tickets_session" 0 "V8-tickets $prefix"
    peer_require_kv 0 "${prefix}_saw_server_hello" 1 "V8-tickets $prefix"
    peer_require_kv 0 "${prefix}_saw_finished" 1 "V8-tickets $prefix"
    peer_require_kv 0 "${prefix}_received_shutdown" 1 "V8-tickets $prefix"
    peer_require_positive 0 "${prefix}_handshake_msgs" "V8-tickets $prefix controller"
    peer_require_kv 0 "${prefix}_sent_client_hello" 0 "V8-tickets $prefix renegotiation"
    peer_require_kv 0 "${prefix}_sent_handshake_msgs" 0 "V8-tickets $prefix renegotiation"
    peer_require_kv 0 "${prefix}_renegotiate_result" 0 "V8-tickets $prefix renegotiation"
    peer_require_kv 0 "${prefix}_renegotiate_pending" 0 "V8-tickets $prefix renegotiation"
    peer_require_kv 0 "${prefix}_second_handshake" 1 "V8-tickets $prefix renegotiation"
    peer_require_kv 0 "${prefix}_second_handshake_error" 0 "V8-tickets $prefix renegotiation"
  done
  peer_require_kv 0 conn1_resumed 0 "V8-tickets first connection"
  peer_require_kv 0 conn2_resumed 0 "V8-tickets second connection"
}

check_V9_tls12() {
  peer_require_kv 0 handshake failed "V9-tls12 refusal"
  peer_require_alert 0 70 "V9-tls12 refusal"
  peer_require_kv 1 handshake complete "V9-tls12 control"
  peer_require_kv 1 alpn h2 "V9-tls12 control"
  peer_require_kv 1 received_shutdown 1 "V9-tls12 control"
}

check_V9_malformed_hello() {
  peer_require_alert 0 "$v9_short_alert" "V9-malformed-hello short"
  peer_require_kv 0 stream alert "V9-malformed-hello short"
  peer_require_alert 1 "$v9_empty_alert" "V9-malformed-hello empty"
  peer_require_kv 1 stream alert "V9-malformed-hello empty"
  peer_require_alert 2 "$v9_sigalgs_alert" "V9-malformed-hello missing sigalgs"
  peer_require_kv 2 stream alert "V9-malformed-hello missing sigalgs"
  peer_require_kv 3 handshake complete "V9-malformed-hello control"
  peer_require_kv 3 alpn h2 "V9-malformed-hello control"
  peer_require_kv 3 received_shutdown 1 "V9-malformed-hello control"
}

check_V10_accessors() {
  peer_require_kv 0 handshake complete "V10-accessors allowed handshake"
  peer_require_kv 0 alpn h2 "V10-accessors allowed handshake"
  peer_require_kv 0 server_subject CN=localhost "V10-accessors allowed handshake"
  peer_require_kv 0 trigger_ok 1 "V10-accessors allowed handshake"
  peer_require_kv 0 sent_len 8 "V10-accessors allowed handshake"
  peer_require_kv 0 received_shutdown 1 "V10-accessors allowed handshake"
  peer_require_kv 1 handshake complete "V10-accessors abrupt handshake"
  peer_require_kv 1 sent_shutdown 0 "V10-accessors abrupt handshake"
  peer_require_kv 1 received_shutdown 0 "V10-accessors abrupt handshake"
  peer_require_kv 1 stream abrupt "V10-accessors abrupt handshake"
  local out=${peer_outputs[2]}
  if [ ! -f "$out" ] || ! grep -Eq '^conn1_bytes=[0-9]+$' "$out"; then
    case_problem "V10-accessors malformed record connection: peer report lacks conn1_bytes"
  fi
  peer_require_kv 3 handshake complete "V10-accessors KeyUpdate handshake"
  peer_require_kv 3 trigger_ok 1 "V10-accessors KeyUpdate"
  peer_require_kv 3 ku_sent not-requested "V10-accessors KeyUpdate"
  peer_require_kv 3 received_hex "" "V10-accessors KeyUpdate"
  peer_require_kv 3 received_shutdown 1 "V10-accessors KeyUpdate"
  peer_require_kv 4 handshake complete "V10-accessors fatal alert handshake"
  peer_require_kv 4 trigger_ok 1 "V10-accessors fatal alert handshake"
  peer_require_kv 4 alert_sent 80 "V10-accessors fatal alert"
  peer_require_kv 4 alert_record_sent 24 "V10-accessors fatal alert"
  peer_require_kv 5 handshake failed "V10-accessors refusal handshake"
  peer_require_alert 5 120 "V10-accessors refusal handshake"
}

check_V11_released() {
  peer_require_kv 0 handshake complete "V11-released completed session"
  peer_require_kv 0 received_shutdown 1 "V11-released completed session"
  peer_require_kv 1 handshake failed "V11-released refused session"
  peer_require_alert 1 120 "V11-released refused session"
  peer_require_kv 2 handshake complete "V11-released abrupt session"
  peer_require_kv 2 sent_shutdown 0 "V11-released abrupt session"
  peer_require_kv 2 received_shutdown 0 "V11-released abrupt session"
  peer_require_kv 2 stream abrupt "V11-released abrupt session"
}

check_V12_reuse() {
  peer_require_kv 0 handshake complete "V12-reuse first sequential session"
  peer_require_kv 0 received_shutdown 1 "V12-reuse first sequential session"
  peer_require_kv 1 handshake complete "V12-reuse second sequential session"
  peer_require_kv 1 received_shutdown 1 "V12-reuse second sequential session"
  peer_require_kv 2 handshake complete "V12-reuse freed interleaved session"
  peer_require_kv 2 received_shutdown 0 "V12-reuse freed interleaved session"
  peer_require_kv 3 handshake complete "V12-reuse live interleaved session"
  peer_require_kv 3 alpn h2 "V12-reuse live interleaved session"
  peer_require_kv 3 sent_len 4 "V12-reuse live interleaved session"
  peer_require_kv 3 echo_len 4 "V12-reuse live interleaved session"
  peer_require_kv 3 echo_match 1 "V12-reuse live interleaved session"
  peer_require_kv 3 received_shutdown 1 "V12-reuse live interleaved session"
}

check_V14_concurrent() {
  local index
  for index in 0 1 2 3 4; do
    peer_require_kv "$index" handshake complete "V14-concurrent peer $index"
    peer_require_kv "$index" alpn h2 "V14-concurrent peer $index"
    peer_require_kv "$index" server_subject CN=localhost "V14-concurrent peer $index"
    peer_require_kv "$index" verify_result 0 "V14-concurrent peer $index"
    peer_require_kv "$index" sent_len 4096 "V14-concurrent peer $index"
    peer_require_kv "$index" echo_len 4096 "V14-concurrent peer $index"
    peer_require_kv "$index" echo_match 1 "V14-concurrent peer $index"
    peer_require_kv "$index" sent_shutdown 1 "V14-concurrent peer $index"
    peer_require_kv "$index" received_shutdown 1 "V14-concurrent peer $index"
    peer_require_kv "$index" stream closed "V14-concurrent peer $index"
    peer_require_kv "$index" alert 0 "V14-concurrent peer $index"
  done
  local evidence="$tmp/threads-V14-concurrent"
  if [ ! -f "$evidence" ]; then
    case_problem "V14-concurrent: the driver wrote no thread evidence file"
    return 0
  fi
  local report=""
  report=$(awk '
    function problem(message) { print message }
    function numeric(value) { return value ~ /^[0-9]+$/ }
    function canonical(value) {
      sub(/^0+/, "", value)
      if (value == "") value = "0"
      return value
    }
    function decimal_ge(a, b) {
      a = sprintf("%s", a)
      b = sprintf("%s", b)
      if (length(a) != length(b)) return length(a) > length(b)
      return a >= b
    }
    function need_exact(key, expected) {
      if (!(key in values)) { problem("missing key " key); return 0 }
      if (values[key] != expected) { problem(key "=" values[key] " expected " expected); return 0 }
      return 1
    }
    function require_numeric(key) {
      if (!(key in values)) { problem("missing key " key); return 0 }
      if (!numeric(values[key])) { problem(key "=" values[key] " is not numeric"); return 0 }
      return 1
    }
    {
      if ($0 == "") next
      pos = index($0, "=")
      if (pos < 2) { problem("malformed line " $0); next }
      key = substr($0, 1, pos - 1)
      value = substr($0, pos + 1)
      if (key in seen) { problem("duplicate key " key); next }
      seen[key] = 1
      values[key] = value
    }
    END {
      expected["worker_count"] = 1
      expected["payload_size"] = 1
      expected["barrier_participants"] = 1
      expected["main_thread"] = 1
      for (i = 1; i <= 4; i++) {
        prefix = "worker_" i "_"
        expected[prefix "thread"] = 1
        expected[prefix "session_new_thread"] = 1
        expected[prefix "handshake_thread"] = 1
        expected[prefix "payload_seed"] = 1
        expected[prefix "session_new_start_ns"] = 1
        expected[prefix "session_new_end_ns"] = 1
        expected[prefix "flow_start_ns"] = 1
        expected[prefix "flow_end_ns"] = 1
      }
      for (key in seen) {
        if (!(key in expected)) problem("unexpected key " key)
      }
      need_exact("worker_count", "4")
      need_exact("payload_size", "4096")
      need_exact("barrier_participants", "5")
      if (require_numeric("main_thread")) main_tid = canonical(values["main_thread"])
      else main_tid = ""
      for (i = 1; i <= 4; i++) {
        prefix = "worker_" i "_"
        have_thread = require_numeric(prefix "thread")
        have_new_thread = require_numeric(prefix "session_new_thread")
        have_handshake_thread = require_numeric(prefix "handshake_thread")
        have_seed = require_numeric(prefix "payload_seed")
        have_new_start = require_numeric(prefix "session_new_start_ns")
        have_new_end = require_numeric(prefix "session_new_end_ns")
        have_flow_start = require_numeric(prefix "flow_start_ns")
        have_flow_end = require_numeric(prefix "flow_end_ns")
        if (have_thread) thread_id[i] = canonical(values[prefix "thread"])
        else thread_id[i] = ""
        if (have_thread && have_new_thread &&
            canonical(values[prefix "session_new_thread"]) != thread_id[i])
          problem(prefix "session_new_thread=" values[prefix "session_new_thread"] " differs from " prefix "thread=" values[prefix "thread"])
        if (have_thread && have_handshake_thread &&
            canonical(values[prefix "handshake_thread"]) != thread_id[i])
          problem(prefix "handshake_thread=" values[prefix "handshake_thread"] " differs from " prefix "thread=" values[prefix "thread"])
        if (have_seed) {
          seed[i] = canonical(values[prefix "payload_seed"])
          if (seed[i] + 0 < 1 || seed[i] + 0 > 4)
            problem(prefix "payload_seed=" values[prefix "payload_seed"] " is outside 1..4")
        } else seed[i] = ""
        if (have_new_start && have_new_end &&
            !decimal_ge(values[prefix "session_new_end_ns"], values[prefix "session_new_start_ns"]))
          problem(prefix "session_new_end_ns=" values[prefix "session_new_end_ns"] " is earlier than " prefix "session_new_start_ns=" values[prefix "session_new_start_ns"])
        if (have_flow_start && have_flow_end &&
            !decimal_ge(values[prefix "flow_end_ns"], values[prefix "flow_start_ns"]))
          problem(prefix "flow_end_ns=" values[prefix "flow_end_ns"] " is earlier than " prefix "flow_start_ns=" values[prefix "flow_start_ns"])
      }
      count = 0
      if (main_tid != "") {
        count++
        tid_value[count] = main_tid
        tid_name[count] = "main_thread"
      }
      for (i = 1; i <= 4; i++) {
        if (thread_id[i] != "") {
          count++
          tid_value[count] = thread_id[i]
          tid_name[count] = "worker_" i "_thread"
        }
      }
      for (a = 1; a <= count; a++) {
        for (b = a + 1; b <= count; b++) {
          if (tid_value[a] == tid_value[b])
            problem("thread id " tid_value[a] " is shared by " tid_name[a] " and " tid_name[b])
        }
      }
      for (a = 1; a <= 4; a++) {
        if (seed[a] == "") continue
        for (b = a + 1; b <= 4; b++) {
          if (seed[b] != "" && seed[a] == seed[b])
            problem("payload seed " seed[a] " is shared by workers " a " and " b)
        }
      }
    }
  ' "$evidence") || {
    case_problem "V14-concurrent: the evidence checker failed"
    return 0
  }
  local line
  while IFS= read -r line; do
    [ -n "$line" ] && case_problem "V14-concurrent evidence: $line"
  done <<<"$report"
}

# ---- Case scenarios ----

case_V1_setup_path() {
  start_case_driver V1-setup-path
  peer_start V1-setup-count --mode count-bytes --connections 12
  peer_wait_index 0 || true
  peer_start V1-setup-control-a --mode handshake --ca "$ca_cert" --alpn h2
  peer_start V1-setup-control-b --mode handshake --ca "$ca_cert" --alpn h2 \
    --client-cert "$client_cert" --client-key "$client_key"
  finish_case V1-setup-path check_V1_setup_path
}

case_V1_cert_load() {
  start_case_driver V1-cert-load
  peer_start V1-cert-count --mode count-bytes --connections 3
  peer_wait_index 0 || true
  peer_start V1-cert-control --mode handshake --ca "$ca_cert" --alpn h2
  finish_case V1-cert-load check_V1_cert_load
}

case_V1_key_load() {
  start_case_driver V1-key-load
  peer_start V1-key-count --mode count-bytes --connections 3
  peer_wait_index 0 || true
  peer_start V1-key-control --mode handshake --ca "$ca_cert" --alpn h2
  finish_case V1-key-load check_V1_key_load
}

case_V1_key_check() {
  start_case_driver V1-key-check
  peer_start V1-key-check-count --mode count-bytes --connections 1
  peer_wait_index 0 || true
  peer_start V1-key-check-control --mode handshake --ca "$ca_cert" --alpn h2
  finish_case V1-key-check check_V1_key_check
}

case_V1_trust() {
  driver_use_absent_store=1
  start_case_driver V1-trust
  peer_start V1-trust-count --mode count-bytes --connections 3
  peer_wait_index 0 || true
  peer_start V1-trust-client-auth --mode handshake --ca "$ca_cert" --alpn h2 \
    --client-cert "$client_cert" --client-key "$client_key"
  peer_start V1-trust-no-client-auth --mode handshake --ca "$ca_cert" --alpn h2
  finish_case V1-trust check_V1_trust
}

case_V2_preference() {
  start_case_driver V2-preference
  peer_start V2-pref-a --mode handshake --ca "$ca_cert" --alpn "http/1.1,h2"
  peer_start V2-pref-b --mode handshake --ca "$ca_cert" --alpn "h2,http/1.1"
  peer_start V2-pref-c --mode handshake --ca "$ca_cert" --alpn "http/1.1,spdy/3"
  finish_case V2-preference check_V2_preference
}

case_V2_no_common() {
  start_case_driver V2-no-common
  peer_start V2-no-common-refusal --mode handshake --ca "$ca_cert" --alpn http/1.1
  peer_start V2-no-common-control --mode handshake --ca "$ca_cert" --alpn h2
  finish_case V2-no-common check_V2_no_common
}

case_V2_allow_none() {
  start_case_driver V2-allow-none
  peer_start V2-allow-none-a --mode handshake --ca "$ca_cert" --no-alpn
  peer_start V2-allow-none-b --mode handshake --ca "$ca_cert" --no-alpn
  peer_start V2-allow-none-c --mode handshake --ca "$ca_cert" --alpn h2
  peer_start V2-allow-none-d --mode handshake --ca "$ca_cert" --alpn h2
  finish_case V2-allow-none check_V2_allow_none
}

case_V2_require_missing() {
  start_case_driver V2-require-missing
  peer_start V2-require-missing-refusal --mode handshake --ca "$ca_cert" --no-alpn
  peer_start V2-require-missing-control --mode handshake --ca "$ca_cert" --alpn h2
  finish_case V2-require-missing check_V2_require_missing
}

case_V2_present_empty() {
  start_case_driver V2-present-empty
  peer_start V2-present-empty-zero-allow --mode raw-alpn --raw-variant zero-length --alpn h2
  peer_start V2-present-empty-zero-require --mode raw-alpn --raw-variant zero-length --alpn h2
  peer_start V2-present-empty-list-allow --mode raw-alpn --raw-variant empty-list --alpn h2
  peer_start V2-present-empty-list-require --mode raw-alpn --raw-variant empty-list --alpn h2
  peer_start V2-present-empty-control --mode handshake --ca "$ca_cert" --alpn h2
  finish_case V2-present-empty check_V2_present_empty
}

case_V2_malformed() {
  start_case_driver V2-malformed
  peer_start V2-malformed-allow --mode raw-alpn --raw-variant malformed --alpn h2
  peer_start V2-malformed-require --mode raw-alpn --raw-variant malformed --alpn h2
  peer_start V2-malformed-control --mode handshake --ca "$ca_cert" --alpn h2
  finish_case V2-malformed check_V2_malformed
}

case_V3_trusted() {
  start_case_driver V3-trusted
  peer_start V3-trusted-peer --mode handshake --ca "$ca_cert" --alpn h2 \
    --client-cert "$client_cert" --client-key "$client_key"
  finish_case V3-trusted check_V3_trusted
}

case_V3_refusal_pair() {
  local case_name=$1 cert=$2 key=$3 check_fn=$4
  start_case_driver "$case_name" --alert-expectations "$v3_malformed_alert"
  if [ -n "$key" ]; then
    peer_start "$case_name-refusal" --mode handshake --ca "$ca_cert" --alpn h2 \
      --client-cert "$cert" --client-key "$key"
  else
    peer_start "$case_name-refusal" --mode handshake --ca "$ca_cert" --alpn h2
  fi
  peer_start "$case_name-control" --mode handshake --ca "$ca_cert" --alpn h2 \
    --client-cert "$client_cert" --client-key "$client_key"
  finish_case "$case_name" "$check_fn"
}

case_V3_missing() {
  case_V3_refusal_pair V3-missing "" "" check_V3_missing
}

case_V3_untrusted() {
  case_V3_refusal_pair V3-untrusted "$untrusted_client_cert" "$untrusted_client_key" \
    check_V3_untrusted
}

case_V3_expired() {
  case_V3_refusal_pair V3-expired "$expired_client_cert" "$expired_client_key" check_V3_expired
}

case_V3_not_yet_valid() {
  case_V3_refusal_pair V3-not-yet-valid "$future_client_cert" "$future_client_key" \
    check_V3_not_yet_valid
}

case_V3_tampered() {
  case_V3_refusal_pair V3-tampered "$tampered_client_cert" "$client_key" check_V3_tampered
}

case_V3_malformed() {
  case_V3_refusal_pair V3-malformed "$malformed_client_cert" "$malformed_client_key" \
    check_V3_malformed
}

case_V4_records() {
  start_case_driver V4-records
  peer_start V4-records-peer --mode echo --ca "$ca_cert" --alpn h2 --payload-pattern 40000
  finish_case V4-records check_V4_records
}

case_V5_chunked() {
  start_case_driver V5-chunked
  peer_start V5-chunked-peer --mode echo --ca "$ca_cert" --alpn h2 --payload-pattern 512
  peer_start V5-chunked-whole --mode echo --ca "$ca_cert" --alpn h2 --payload-pattern 512
  finish_case V5-chunked check_V5_chunked
}

case_V6_close() {
  start_case_driver V6-close
  peer_start V6-close-peer --mode peer-close --ca "$ca_cert" --alpn h2 \
    --payload-hex 706565722d64617461
  finish_case V6-close check_V6_close
}

case_V6_write_after_shutdown() {
  start_case_driver V6-write-after-shutdown
  peer_start V6-write-after-shutdown-peer --mode read-report --ca "$ca_cert" --alpn h2
  finish_case V6-write-after-shutdown check_V6_write_after_shutdown
}

case_V6_truncated() {
  start_case_driver V6-truncated
  peer_start V6-truncated-peer --mode truncate --ca "$ca_cert" --alpn h2 \
    --payload-hex 706565722d64617461
  peer_start V6-truncated-clean --mode handshake --ca "$ca_cert" --alpn h2
  finish_case V6-truncated check_V6_truncated
}

case_V6_shutdown_incomplete() {
  start_case_driver V6-shutdown-incomplete
  peer_start V6-shutdown-incomplete-count --mode count-bytes --connections 1
  peer_wait_index 0 || true
  peer_start V6-shutdown-incomplete-control --mode handshake --ca "$ca_cert" --alpn h2
  finish_case V6-shutdown-incomplete check_V6_shutdown_incomplete
}

case_V6_write_after_peer_close() {
  start_case_driver V6-write-after-peer-close
  peer_start V6-write-after-peer-close-peer --mode peer-close-write --ca "$ca_cert" --alpn h2
  finish_case V6-write-after-peer-close check_V6_write_after_peer_close
}

case_V7_keyupdate() {
  start_case_driver V7-keyupdate
  peer_start V7-keyupdate-notreq --mode keyupdate --ca "$ca_cert" --alpn h2 \
    --ku-type not-requested
  peer_start V7-keyupdate-req --mode keyupdate --ca "$ca_cert" --alpn h2 --ku-type requested
  peer_start V7-keyupdate-req-data --mode keyupdate --ca "$ca_cert" --alpn h2 \
    --ku-type requested --ku-data-hex 7061796c6f6164
  peer_start V7-keyupdate-notreq-data --mode keyupdate --ca "$ca_cert" --alpn h2 \
    --ku-type not-requested --ku-data-hex 64617461
  peer_start V7-keyupdate-shutdown --mode keyupdate --ca "$ca_cert" --alpn h2 \
    --ku-type requested
  finish_case V7-keyupdate check_V7_keyupdate
}

case_V8_tickets() {
  start_case_driver V8-tickets
  peer_start V8-tickets-peer --mode tickets --ca "$ca_cert" --alpn h2 --connections 2
  finish_case V8-tickets check_V8_tickets
}

case_V9_tls12() {
  start_case_driver V9-tls12
  peer_start V9-tls12-refusal --mode handshake --ca "$ca_cert" --alpn h2 \
    --min-version tls1.2 --max-version tls1.2
  peer_start V9-tls12-control --mode handshake --ca "$ca_cert" --alpn h2
  finish_case V9-tls12 check_V9_tls12
}

case_V9_malformed_hello() {
  start_case_driver V9-malformed-hello \
    --alert-expectations "$v9_short_alert,$v9_empty_alert,$v9_sigalgs_alert"
  peer_start V9-malformed-short --mode raw-hello --raw-variant short --alpn h2
  peer_start V9-malformed-empty --mode raw-hello --raw-variant empty --alpn h2
  peer_start V9-malformed-sigalgs --mode raw-hello --raw-variant nosigalgs --alpn h2
  peer_start V9-malformed-control --mode handshake --ca "$ca_cert" --alpn h2
  finish_case V9-malformed-hello check_V9_malformed_hello
}

case_V10_accessors() {
  start_case_driver V10-accessors
  peer_start V10-accessors-allowed --mode send-close --ca "$ca_cert" --alpn h2 \
    --payload-hex 6275666665726564
  peer_start V10-accessors-abrupt --mode truncate --ca "$ca_cert" --alpn h2 \
    --payload-hex 616272757074
  peer_start V10-accessors-count --mode count-bytes --connections 1
  peer_wait_index 2 || true
  peer_start V10-accessors-keyupdate --mode keyupdate --ca "$ca_cert" --alpn h2 \
    --ku-type not-requested
  peer_start V10-accessors-fatal --mode fatal-alert --ca "$ca_cert" --alpn h2 \
    --cipher TLS_AES_128_GCM_SHA256 --alert-desc 80
  peer_start V10-accessors-refusal --mode handshake --ca "$ca_cert" --alpn http/1.1
  finish_case V10-accessors check_V10_accessors
}

case_V11_released() {
  start_case_driver V11-released
  peer_start V11-released-completed --mode handshake --ca "$ca_cert" --alpn h2
  peer_start V11-released-refused --mode handshake --ca "$ca_cert" --alpn http/1.1
  peer_start V11-released-abrupt --mode truncate --ca "$ca_cert" --alpn h2
  finish_case V11-released check_V11_released
}

case_V12_reuse() {
  start_case_driver V12-reuse
  peer_start V12-reuse-first --mode handshake --ca "$ca_cert" --alpn h2
  peer_start V12-reuse-second --mode handshake --ca "$ca_cert" --alpn h2
  peer_start V12-reuse-freed --mode handshake --ca "$ca_cert" --alpn h2
  peer_start V12-reuse-live --mode echo --ca "$ca_cert" --alpn h2 --payload-hex 6c697665
  finish_case V12-reuse check_V12_reuse
}

case_V14_concurrent() {
  rm -f "$tmp/threads-V14-concurrent"
  start_case_driver V14-concurrent --evidence-file "$tmp/threads-V14-concurrent"
  peer_start V14-control --mode echo --ca "$ca_cert" --alpn h2 \
    --payload-pattern 4096 --payload-seed 0
  local seed
  for seed in 1 2 3 4; do
    peer_start "V14-worker-$seed" --mode echo --ca "$ca_cert" --alpn h2 \
      --payload-pattern 4096 --payload-seed "$seed"
  done
  finish_case V14-concurrent check_V14_concurrent
}

case_V13_import() {
  reset_case
  current_case=V13-import
  cases=$((cases + 1))
  local out="$tmp/driver-V13-import.out"
  local err="$tmp/driver-V13-import.err"
  local valgrind_log="$tmp/valgrind-V13-import.log"
  : >"$out"
  : >"$err"
  local cmd
  if [ "$use_valgrind" -eq 1 ]; then
    cmd=(timeout 300 valgrind --tool=memcheck --leak-check=full \
      --show-leak-kinds=definite,indirect,possible \
      --errors-for-leak-kinds=definite,indirect \
      --error-exitcode=99 --num-callers=24 --log-file="$valgrind_log" \
      "$binary" --case V13-import --repo-root "$root")
  else
    cmd=(timeout 120 "$binary" --case V13-import --repo-root "$root")
  fi
  local status=0
  "${cmd[@]}" >"$out" 2>"$err" || status=$?
  local reasons=()
  local valgrind_reason=""
  if ! check_valgrind V13-import "$valgrind_log" "$status"; then
    if [ -n "$valgrind_reason" ]; then
      reasons+=("$valgrind_reason")
    else
      reset_case
      return 0
    fi
  fi
  local line_count
  line_count=$(wc -l <"$out")
  line_count=${line_count// /}
  if [ "$line_count" -ne 1 ]; then
    harness_problem "V13-import: expected one result line, got $line_count"
    reset_case
    return 0
  fi
  local line
  line=$(head -n 1 "$out")
  if [ -s "$err" ]; then
    reasons+=("driver wrote to stderr: $(head -n 1 "$err")")
  fi
  if [ "$status" -ne 0 ] || [ "$line" != "V13-import ok" ]; then
    case $line in
    "V13-import FAIL: "*) reasons+=("$line") ;;
    *) reasons+=("driver exit $status with result line '$line'") ;;
    esac
  fi
  local import_out="$tmp/import-check.out"
  local import_err="$tmp/import-check.err"
  local import_status=0
  (cd "$root" && timeout 120 lake env lean tests/server/ImportCheck.lean) \
    >"$import_out" 2>"$import_err" || import_status=$?
  if [ "$import_status" -ne 0 ]; then
    reasons+=("ImportCheck.lean did not compile (exit $import_status: $(head -n 1 "$import_err"))")
  fi
  if [ "${#reasons[@]}" -gt 0 ]; then
    local joined=""
    for reason in "${reasons[@]}"; do
      if [ -z "$joined" ]; then joined=$reason; else joined="$joined; $reason"; fi
    done
    printf 'V13-import FAIL: %s\n' "$joined"
    case_failed=$((case_failed + 1))
  else
    printf 'V13-import ok\n'
    case_passed=$((case_passed + 1))
  fi
  reset_case
}

if [ "$filter_set" -eq 0 ] || [ "$filter" = V1-setup-path ]; then case_V1_setup_path; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V1-cert-load ]; then case_V1_cert_load; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V1-key-load ]; then case_V1_key_load; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V1-key-check ]; then case_V1_key_check; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V1-trust ]; then case_V1_trust; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V2-preference ]; then case_V2_preference; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V2-no-common ]; then case_V2_no_common; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V2-allow-none ]; then case_V2_allow_none; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V2-require-missing ]; then case_V2_require_missing; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V2-present-empty ]; then case_V2_present_empty; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V2-malformed ]; then case_V2_malformed; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V3-trusted ]; then case_V3_trusted; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V3-missing ]; then case_V3_missing; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V3-untrusted ]; then case_V3_untrusted; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V3-expired ]; then case_V3_expired; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V3-not-yet-valid ]; then case_V3_not_yet_valid; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V3-tampered ]; then case_V3_tampered; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V3-malformed ]; then case_V3_malformed; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V4-records ]; then case_V4_records; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V5-chunked ]; then case_V5_chunked; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V6-close ]; then case_V6_close; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V6-write-after-shutdown ]; then case_V6_write_after_shutdown; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V6-truncated ]; then case_V6_truncated; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V6-shutdown-incomplete ]; then case_V6_shutdown_incomplete; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V6-write-after-peer-close ]; then case_V6_write_after_peer_close; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V7-keyupdate ]; then case_V7_keyupdate; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V8-tickets ]; then case_V8_tickets; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V9-tls12 ]; then case_V9_tls12; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V9-malformed-hello ]; then case_V9_malformed_hello; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V10-accessors ]; then case_V10_accessors; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V11-released ]; then case_V11_released; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V12-reuse ]; then case_V12_reuse; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V13-import ]; then case_V13_import; fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = V14-concurrent ]; then case_V14_concurrent; fi

if [ "$filter_set" -eq 1 ]; then
  printf 'server: %d case(s), %d passed, %d failed, %d harness error(s); filtered case %s\n' \
    "$cases" "$case_passed" "$case_failed" "$harness_errors" "$filter"
else
  printf 'server: %d case(s), %d passed, %d failed, %d harness error(s)\n' \
    "$cases" "$case_passed" "$case_failed" "$harness_errors"
fi

if [ "$harness_errors" -gt 0 ]; then
  exit 2
fi
if [ "$case_failed" -gt 0 ]; then
  exit 1
fi
exit 0
