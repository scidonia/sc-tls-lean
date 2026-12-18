#!/usr/bin/env bash
#
# The TLS conformance suite.
#
# Generates fresh credentials under a temporary directory, starts the independent peer fixture on loopback for
# each peer case, and runs one invocation per case with exactly that case's arguments. Each invocation's single
# result line is checked against its own exit status. The bridge driver then runs unchanged as its own group.
# Every case runs even when an earlier one failed.
#
# Usage:
#   tests/suite/run.sh                    the full suite, the bridge group, and the handshake group
#   tests/suite/run.sh --case S9-session  only the named suite case, with its loopback peer
#
# Exit status: 0 every selected case (and the bridge group, when run) passed; 1 a case failed; 2 the harness
# could not run or the filter named an unknown case.

set -u -o pipefail
export LC_ALL=C

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd) || {
  printf 'suite: cannot resolve the script directory\n' >&2
  exit 2
}
root=$(CDPATH='' cd -- "$here/../.." && pwd) || {
  printf 'suite: cannot resolve the repository root\n' >&2
  exit 2
}

binary="$root/.lake/build/bin/tls-contract"
peer_source="$root/fixtures/bridge/peer.c"
bridge_runner="$root/tests/bridge/run.sh"
handshake_runner="$root/tests/handshake/run.sh"

filter=""
filter_set=0
while [ "$#" -gt 0 ]; do
  case $1 in
  --case)
    if [ "$#" -lt 2 ]; then
      printf 'suite: --case needs a case name\n' >&2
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
  *)
    printf 'suite: unknown argument %s\n' "$1" >&2
    exit 2
    ;;
  esac
done
if [ "$filter_set" -eq 1 ]; then
  case $filter in
  C5 | S6-stall | S7-write-order | S9-session | S10-close | S10-refused | \
    S11-incomplete-pair | S11-cert-load | S11-key-load | S11-identity-status | \
    S11-key-check | S11-mtls | S12-abandon | \
    S13-alert | S13-buffered | S13-idle | S13-abort | S13-other-alert | \
    S13-record | S13-released | S13-abandoned | \
    S14-after-data | S14-before-data | S14-no-identity | S14-opt-out | \
    S15-env-file | S15-env-dir | S15-no-store | S15-unusable-store | \
    S16-fallback) ;;
  *)
    printf 'suite: unknown case %s\n' "$filter" >&2
    exit 2
    ;;
  esac
fi

if ! command -v "${CC:-cc}" >/dev/null 2>&1; then
  printf 'suite: no C compiler on PATH\n' >&2
  exit 2
fi
for tool in cp openssl mktemp timeout cmp chmod cat; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'suite: %s is not on PATH\n' "$tool" >&2
    exit 2
  fi
done
if [ ! -x "$binary" ]; then
  printf 'suite: %s is missing or not executable; build the tls-contract executable first\n' \
    "$binary" >&2
  exit 2
fi
if [ ! -f "$peer_source" ]; then
  printf 'suite: the peer fixture %s is missing\n' "$peer_source" >&2
  exit 2
fi
if [ ! -f "$bridge_runner" ]; then
  printf 'suite: the bridge driver %s is missing\n' "$bridge_runner" >&2
  exit 2
fi
if [ ! -f "$handshake_runner" ]; then
  printf 'suite: the handshake driver %s is missing\n' "$handshake_runner" >&2
  exit 2
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sc-tls-suite.XXXXXX") || {
  printf 'suite: cannot create a temporary directory\n' >&2
  exit 2
}

peer_pid=""
peer_stdout=""
peer_stderr=""
peer_host=""
peer_port=""
extra_pids=()
extra_port=""

cases=0
case_passed=0
case_failed=0
harness_errors=0

harness_problem() {
  harness_errors=$((harness_errors + 1))
  printf 'suite: %s\n' "$1" >&2
}

stop_one_peer() {
  local pid=$1
  if [ -z "${pid:-}" ]; then
    return 0
  fi
  local waited=0
  while kill -0 "$pid" 2>/dev/null && [ "$waited" -lt 50 ]; do
    sleep 0.1
    waited=$((waited + 1))
  done
  if kill -0 "$pid" 2>/dev/null; then
    kill -TERM "$pid" 2>/dev/null || true
    sleep 0.2
    kill -KILL "$pid" 2>/dev/null || true
  fi
  wait "$pid" 2>/dev/null || true
}

stop_peer() {
  if [ -z "${peer_pid:-}" ]; then
    return 0
  fi
  local pid=$peer_pid
  peer_pid=""
  stop_one_peer "$pid"
}

# Stop every peer started for a multi-peer case. The S11-mtls case connects to three strict peers in one
# invocation, so they must all outlive that invocation and be released together.
stop_extra_peers() {
  local pid
  for pid in "${extra_pids[@]}"; do
    stop_one_peer "$pid"
  done
  extra_pids=()
}

# The EXIT/INT/TERM trap invokes cleanup; shellcheck cannot see that reference.
# shellcheck disable=SC2329
cleanup() {
  local status=$?
  trap - EXIT INT TERM
  stop_peer
  stop_extra_peers
  if [ -n "${tmp:-}" ] && [ -d "$tmp" ]; then
    if ! rm -rf "$tmp"; then
      printf 'suite: could not remove the temporary directory %s; it is retained\n' "$tmp" >&2
      if [ "$status" -eq 0 ]; then
        status=2
      fi
    fi
  fi
  exit "$status"
}
trap cleanup EXIT INT TERM

# One authority and one leaf for `localhost`. Every file is created under the temporary directory and removed
# by the trap; no private key is committed.
generate_credentials() {
  local dir=$1
  if ! openssl req -x509 -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/ca.key" -out "$dir/ca.crt" -days 2 \
    -subj "/CN=sc-tls suite CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    >"$dir/ca.log" 2>&1; then
    printf 'suite: could not generate the certificate authority\n' >&2
    sed 's/^/    /' "$dir/ca.log" >&2
    return 1
  fi
  printf '%s\n' \
    'basicConstraints=critical,CA:FALSE' \
    'keyUsage=critical,digitalSignature,keyEncipherment' \
    'extendedKeyUsage=serverAuth' \
    'subjectAltName=DNS:localhost' >"$dir/localhost.ext"
  if ! openssl req -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/server.key" -out "$dir/server.csr" \
    -subj "/CN=localhost" >"$dir/server.log" 2>&1 ||
    ! openssl x509 -req -in "$dir/server.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
      -CAcreateserial -out "$dir/server.crt" -days 2 -sha256 \
      -extfile "$dir/localhost.ext" >>"$dir/server.log" 2>&1; then
    printf 'suite: could not generate the trusted localhost leaf\n' >&2
    sed 's/^/    /' "$dir/server.log" >&2
    return 1
  fi
  # The client identity is issued by its own authority. The strict peer trusts exactly that authority, so a
  # session without the pair is refused while the generated leaf authenticates.
  if ! openssl req -x509 -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/client-ca.key" -out "$dir/client-ca.crt" -days 2 \
    -subj "/CN=sc-tls suite client CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    >"$dir/client-ca.log" 2>&1; then
    printf 'suite: could not generate the client certificate authority\n' >&2
    sed 's/^/    /' "$dir/client-ca.log" >&2
    return 1
  fi
  printf '%s\n' \
    'basicConstraints=critical,CA:FALSE' \
    'keyUsage=critical,digitalSignature,keyEncipherment' \
    'extendedKeyUsage=clientAuth' >"$dir/client.ext"
  if ! openssl req -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/client.key" -out "$dir/client.csr" \
    -subj "/CN=sc-tls client identity" >"$dir/client.log" 2>&1 ||
    ! openssl x509 -req -in "$dir/client.csr" -CA "$dir/client-ca.crt" -CAkey "$dir/client-ca.key" \
      -CAcreateserial -out "$dir/client.crt" -days 2 -sha256 \
      -extfile "$dir/client.ext" >>"$dir/client.log" 2>&1; then
    printf 'suite: could not generate the client identity leaf\n' >&2
    sed 's/^/    /' "$dir/client.log" >&2
    return 1
  fi
  # A second valid private key is what the key-check case pairs with the certificate; it must parse, and it
  # must not be the key the certificate was issued with.
  if ! openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
    -out "$dir/client-other.key" >"$dir/client-other.log" 2>&1; then
    printf 'suite: could not generate the second client private key\n' >&2
    sed 's/^/    /' "$dir/client-other.log" >&2
    return 1
  fi
  # The malformed inputs must be present and nonempty: a missing file would exercise the path probe rather
  # than the certificate or key loader.
  printf 'not a PEM certificate\n' >"$dir/client-bad.crt"
  printf 'not a PEM private key\n' >"$dir/client-bad.key"
  return 0
}

if ! generate_credentials "$tmp"; then
  exit 2
fi
ca_cert="$tmp/ca.crt"
server_cert="$tmp/server.crt"
server_key="$tmp/server.key"
client_ca="$tmp/client-ca.crt"
client_cert="$tmp/client.crt"
client_key="$tmp/client.key"
client_other_key="$tmp/client-other.key"
client_bad_cert="$tmp/client-bad.crt"
client_bad_key="$tmp/client-bad.key"
unreadable_ca="$tmp/ca-unreadable.crt"
absent_ca="$tmp/ca-absent.crt"

# The C5 controls are meaningful only when the harness proves them itself: the unreadable path is a nonempty
# byte-identical copy of the valid CA that this process cannot read, and the absent path does not exist. A
# filtered peer case does not prepare them.
if [ "$filter_set" -eq 0 ] || [ "$filter" = C5 ]; then
  if ! cp -- "$ca_cert" "$unreadable_ca"; then
    printf 'suite: could not copy %s to %s\n' "$ca_cert" "$unreadable_ca" >&2
    exit 2
  fi
  if ! cmp -s -- "$ca_cert" "$unreadable_ca"; then
    printf 'suite: the copied CA file %s is not identical to %s\n' "$unreadable_ca" "$ca_cert" >&2
    exit 2
  fi
  if [ -e "$absent_ca" ]; then
    printf 'suite: the absent CA path %s already exists\n' "$absent_ca" >&2
    exit 2
  fi
  if ! cat "$ca_cert" >/dev/null; then
    printf 'suite: the valid CA file %s cannot be read\n' "$ca_cert" >&2
    exit 2
  fi
  if ! cat "$unreadable_ca" >/dev/null; then
    printf 'suite: the CA copy %s cannot be read before it is made unreadable\n' "$unreadable_ca" >&2
    exit 2
  fi
  if ! chmod 000 "$unreadable_ca"; then
    printf 'suite: could not make the CA copy %s unreadable\n' "$unreadable_ca" >&2
    exit 2
  fi
  if cat "$unreadable_ca" >/dev/null 2>&1; then
    printf 'suite: the chmod-000 CA file %s is still readable to this process\n' "$unreadable_ca" >&2
    exit 2
  fi
fi

peer_binary="$tmp/peer"
if ! "${CC:-cc}" -O2 -Wall -Wextra -o "$peer_binary" "$peer_source" -lssl -lcrypto \
  >"$tmp/peer-build.log" 2>&1; then
  printf 'suite: could not build the peer fixture\n' >&2
  sed 's/^/    /' "$tmp/peer-build.log" >&2
  exit 2
fi

# Start one peer on an ephemeral loopback port and wait until it reports the address it actually bound. The
# reported address is asserted to be `127.0.0.1` and its port must be usable; `peer_port` then carries it.
start_peer() {
  local label=$1
  local cert=$2
  local key=$3
  shift 3
  peer_stdout="$tmp/peer-$label.out"
  peer_stderr="$tmp/peer-$label.err"
  : >"$peer_stdout"
  : >"$peer_stderr"
  "$peer_binary" --port 0 --cert "$cert" --key "$key" "$@" >"$peer_stdout" 2>"$peer_stderr" &
  peer_pid=$!

  local waited=0
  while :; do
    if [ -s "$peer_stdout" ]; then
      local line=""
      IFS= read -r line <"$peer_stdout" || true
      case $line in
      "peer: listening 127.0.0.1:"*)
        peer_host="127.0.0.1"
        peer_port="${line##*:}"
        break
        ;;
      *)
        harness_problem "$label: unexpected peer readiness line: $line"
        return 1
        ;;
      esac
    fi
    if ! kill -0 "$peer_pid" 2>/dev/null; then
      harness_problem "$label: the peer exited before reporting readiness (stderr: $peer_stderr)"
      return 1
    fi
    if [ "$waited" -ge 100 ]; then
      harness_problem "$label: the peer did not report readiness within 10s"
      return 1
    fi
    sleep 0.1
    waited=$((waited + 1))
  done

  case $peer_port in
  '' | *[!0-9]*)
    harness_problem "$label: the peer reported a non-numeric port: $peer_port"
    return 1
    ;;
  esac
  if [ "$peer_port" -lt 1 ] || [ "$peer_port" -gt 65535 ]; then
    harness_problem "$label: the peer reported an out-of-range port: $peer_port"
    return 1
  fi
  printf 'suite: %s peer pid %s bound %s:%s\n' \
    "$label" "$peer_pid" "$peer_host" "$peer_port"
  return 0
}

# Start one more peer for a case that talks to several in one invocation. The peer's pid is retained in
# `extra_pids` so it outlives this function, and its asserted loopback port is returned in `extra_port`.
start_extra_peer() {
  local label=$1
  local cert=$2
  local key=$3
  shift 3
  local stdout_file="$tmp/peer-$label.out"
  local stderr_file="$tmp/peer-$label.err"
  : >"$stdout_file"
  : >"$stderr_file"
  "$peer_binary" --port 0 --cert "$cert" --key "$key" "$@" >"$stdout_file" 2>"$stderr_file" &
  local pid=$!
  extra_pids+=("$pid")

  local waited=0
  local port=""
  while :; do
    if [ -s "$stdout_file" ]; then
      local line=""
      IFS= read -r line <"$stdout_file" || true
      case $line in
      "peer: listening 127.0.0.1:"*)
        port="${line##*:}"
        break
        ;;
      *)
        harness_problem "$label: unexpected peer readiness line: $line"
        return 1
        ;;
      esac
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      harness_problem "$label: the peer exited before reporting readiness (stderr: $stderr_file)"
      return 1
    fi
    if [ "$waited" -ge 100 ]; then
      harness_problem "$label: the peer did not report readiness within 10s"
      return 1
    fi
    sleep 0.1
    waited=$((waited + 1))
  done

  case $port in
  '' | *[!0-9]*)
    harness_problem "$label: the peer reported a non-numeric port: $port"
    return 1
    ;;
  esac
  if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
    harness_problem "$label: the peer reported an out-of-range port: $port"
    return 1
  fi
  extra_port=$port
  printf 'suite: %s peer pid %s bound 127.0.0.1:%s\n' "$label" "$pid" "$port"
  return 0
}

# Run one invocation for `case_name`, requiring exactly one result line that agrees with the exit status and a
# clean stderr. A case's own `FAIL` line is reported and counted as a case failure; any other disagreement is a
# harness error, so an exit-0 run cannot stand in for a verdict it did not print.
invoke_case() {
  local case_name=$1
  shift
  cases=$((cases + 1))

  local stdout_file="$tmp/stdout-$case_name.log"
  local stderr_file="$tmp/stderr-$case_name.log"
  local status=0
  timeout 120 "$binary" --case "$case_name" "$@" >"$stdout_file" 2>"$stderr_file" || status=$?

  if [ "$status" -eq 124 ]; then
    harness_problem "$case_name: the invocation did not finish within its deadline"
    return
  fi
  if [ "$status" -eq 126 ] || [ "$status" -eq 127 ]; then
    harness_problem "$case_name: could not launch $binary (exit $status)"
    if [ -s "$stderr_file" ]; then
      sed 's/^/suite: stderr: /' "$stderr_file" >&2
    fi
    return
  fi
  if [ "$status" -eq 2 ]; then
    harness_problem "$case_name: the case runner rejected its arguments"
    if [ -s "$stderr_file" ]; then
      sed 's/^/suite: stderr: /' "$stderr_file" >&2
    fi
    return
  fi

  local line_count
  line_count=$(wc -l <"$stdout_file")
  line_count=${line_count// /}
  if [ "$line_count" -ne 1 ]; then
    harness_problem "$case_name: expected one result line, got $line_count"
    sed 's/^/suite: stdout: /' "$stdout_file" >&2
    return
  fi

  local line
  line=$(head -n 1 "$stdout_file")
  if [ -s "$stderr_file" ]; then
    harness_problem "$case_name: the invocation wrote to stderr"
    sed 's/^/suite: stderr: /' "$stderr_file" >&2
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
  harness_problem "$case_name: exit $status but the result line was '$line'"
}

# Record one S11-key-check raw-detector control. Each control contributes one case result, so a filtered run
# cannot be read as green because the public invocation alone passed; its missed assertions become one FAIL
# line in the case's own vocabulary.
record_control() {
  local name=$1
  shift
  cases=$((cases + 1))
  if [ "$#" -eq 0 ]; then
    printf 'S11-key-check control %s ok\n' "$name"
    case_passed=$((case_passed + 1))
    return
  fi
  local reason="" item
  for item in "$@"; do
    if [ -z "$reason" ]; then
      reason=$item
    else
      reason="$reason; $item"
    fi
  done
  printf 'S11-key-check FAIL: %s\n' "$reason"
  case_failed=$((case_failed + 1))
}

# Wait for the case's one reporting peer to finish after the client's transport ended, then assert the single
# structured line it wrote for that same connection. Both fields are parsed from that line and compared with
# the expected ending; a report that is missing, duplicated, unparsable, or carries another value fails the
# case. The wait is bounded by the peer's own receive timeout plus a margin, so a peer that never ends is a
# harness error instead of an unbounded wait. The observation contributes its own case result.
record_peer_report() {
  local name=$1
  local expected_stream=$2
  local expected_shutdown=$3
  cases=$((cases + 1))

  local pid=${peer_pid:-}
  if [ -z "$pid" ]; then
    harness_problem "$name: no peer is running to report"
    return
  fi
  local waited=0
  while kill -0 "$pid" 2>/dev/null && [ "$waited" -lt 200 ]; do
    sleep 0.1
    waited=$((waited + 1))
  done
  if kill -0 "$pid" 2>/dev/null; then
    harness_problem "$name: the reporting peer did not finish within 20s of the client's transport ending"
    return
  fi
  local status=0
  peer_pid=""
  wait "$pid" || status=$?
  if [ "$status" -ne 0 ]; then
    harness_problem "$name: the reporting peer exited $status"
    return
  fi

  local line_count=0 report="" line
  while IFS= read -r line; do
    case $line in
    "peer: listening "*) continue ;;
    esac
    report=$line
    line_count=$((line_count + 1))
  done <"$peer_stdout"
  if [ "$line_count" -ne 1 ]; then
    printf '%s FAIL: the peer wrote %d ending report line(s) for its connection, expected exactly one\n' \
      "$name" "$line_count"
    case_failed=$((case_failed + 1))
    return
  fi

  local rest=${report#"peer: "}
  local stream_field="" shutdown_field="" extra=""
  read -r stream_field shutdown_field extra <<<"$rest"
  if [ "$stream_field" != "stream=$expected_stream" ] ||
    [ "$shutdown_field" != "received_shutdown=$expected_shutdown" ] ||
    [ -n "$extra" ]; then
    printf '%s FAIL: the peer reported "%s"; expected "stream=%s received_shutdown=%s" on one line\n' \
      "$name" "$report" "$expected_stream" "$expected_shutdown"
    case_failed=$((case_failed + 1))
    return
  fi
  printf '%s peer ok\n' "$name"
  case_passed=$((case_passed + 1))
}

# Start a count-bytes peer for the raw detector controls and publish its port in `control_port`. An optional
# preload is applied to the peer process's environment only, never to this suite; `marker` is the path that
# shim records its injected call in.
start_control_peer() {
  local label=$1
  local cert=$2
  local key=$3
  local preload=${4:-}
  local marker=${5:-}
  control_stdout="$tmp/peer-$label.out"
  control_stderr="$tmp/peer-$label.err"
  : >"$control_stdout"
  : >"$control_stderr"
  if [ -n "$preload" ]; then
    timeout 45 env LD_PRELOAD="$preload" SC_PEER_EINTR_MARKER="$marker" \
      "$peer_binary" --port 0 --cert "$cert" --key "$key" --mode count-bytes \
      >"$control_stdout" 2>"$control_stderr" &
  else
    timeout 45 "$peer_binary" --port 0 --cert "$cert" --key "$key" --mode count-bytes \
      >"$control_stdout" 2>"$control_stderr" &
  fi
  control_pid=$!
  extra_pids+=("$control_pid")

  local waited=0
  control_port=""
  while :; do
    if [ -s "$control_stdout" ]; then
      local line=""
      IFS= read -r line <"$control_stdout" || true
      case $line in
      "peer: listening 127.0.0.1:"*)
        control_port="${line##*:}"
        break
        ;;
      *)
        harness_problem "$label: unexpected peer readiness line: $line"
        return 1
        ;;
      esac
    fi
    if ! kill -0 "$control_pid" 2>/dev/null; then
      harness_problem "$label: the peer exited before reporting readiness (stderr: $control_stderr)"
      return 1
    fi
    if [ "$waited" -ge 100 ]; then
      harness_problem "$label: the peer did not report readiness within 10s"
      return 1
    fi
    sleep 0.1
    waited=$((waited + 1))
  done

  case $control_port in
  '' | *[!0-9]*)
    harness_problem "$label: the peer reported a non-numeric port: $control_port"
    return 1
    ;;
  esac
  if [ "$control_port" -lt 1 ] || [ "$control_port" -gt 65535 ]; then
    harness_problem "$label: the peer reported an out-of-range port: $control_port"
    return 1
  fi
  printf 'suite: %s peer pid %s bound 127.0.0.1:%s\n' "$label" "$control_pid" "$control_port"
  return 0
}

# Run the local raw count client once. Its stdout is the bytes the peer sent on this connection, so a normal
# count line and its absence are both observable without reaching anything outside loopback.
run_raw_client() {
  local port=$1
  local payload=$2
  local mode=$3
  local stdout_file=$4
  local stderr_file=$5
  timeout 50 "$raw_client_binary" "$port" "$payload" "$mode" \
    >"$stdout_file" 2>"$stderr_file"
}

# S8: the readable trust anchor is accepted, the absent path is refused as `setup`, and the unreadable path is
# refused as `caFile`. The absent path is passed explicitly so the case does not derive it.
if [ "$filter_set" -eq 0 ] || [ "$filter" = C5 ]; then
  invoke_case C5 --ca "$ca_cert" --ca-unreadable "$unreadable_ca" --ca-absent "$absent_ca"
fi

# S6: the echo peer is silent after the handshake, so the public read reports `wantRead`.
if [ "$filter_set" -eq 0 ] || [ "$filter" = S6-stall ]; then
  if start_peer S6-stall "$server_cert" "$server_key" --mode echo; then
    invoke_case S6-stall --ca "$ca_cert" --peer-port "$peer_port"
  fi
  stop_peer
fi

# S7: the public write resumes at the accepted count and the echo matches the payload in order.
if [ "$filter_set" -eq 0 ] || [ "$filter" = S7-write-order ]; then
  if start_peer S7-write-order "$server_cert" "$server_key" --mode echo; then
    invoke_case S7-write-order --ca "$ca_cert" --peer-port "$peer_port"
  fi
  stop_peer
fi

# S9: the public session negotiates h2, observes a silent read, exchanges plaintext, shuts down, and frees.
if [ "$filter_set" -eq 0 ] || [ "$filter" = S9-session ]; then
  if start_peer S9-session "$server_cert" "$server_key" --mode echo --alpn h2; then
    invoke_case S9-session --ca "$ca_cert" --peer-port "$peer_port" --client-alpn h2,http/1.1
  fi
  stop_peer
fi

# S10: a caller abandons a request prefix at rest; shutdown reports `queued`, the peer echoes the prefix and
# accepts the close_notify. The refused control starts no handshake and queues no alert.
if [ "$filter_set" -eq 0 ] || [ "$filter" = S10-close ]; then
  if start_peer S10-close "$server_cert" "$server_key" --mode echo; then
    invoke_case S10-close --ca "$ca_cert" --peer-port "$peer_port"
  fi
  stop_peer
fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = S10-refused ]; then
  invoke_case S10-refused --ca "$ca_cert"
fi

# S12: a session that accepted a short payload is abandoned with the ciphertext that write queued never taken
# or sent. The public invocation asserts the abandoned surface; the reporting peer's own single line asserts
# how that one connection ended, after the client has ended its transport.
if [ "$filter_set" -eq 0 ] || [ "$filter" = S12-abandon ]; then
  if start_peer S12-abandon "$server_cert" "$server_key" --mode echo-report; then
    invoke_case S12-abandon --ca "$ca_cert" --peer-port "$peer_port"
    record_peer_report S12-abandon truncated 0
  fi
  stop_peer
fi

# S13: a terminal TLS refusal is observed through the public `failure?` without consuming buffered plaintext.
# The strict TLS 1.3 peer refuses the no-identity session with certificate_required; the echo peer stays idle;
# the truncate peer ends a bare transport; and the buffered case's peer sends one complete response and ends.
if [ "$filter_set" -eq 0 ] || [ "$filter" = S13-alert ]; then
  if start_peer S13-alert "$server_cert" "$server_key" --mode echo \
    --min-proto tls1.3 --max-proto tls1.3 --require-client-cert "$client_ca"; then
    invoke_case S13-alert --ca "$ca_cert" --peer-port "$peer_port"
  fi
  stop_peer
fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = S13-buffered ]; then
  buffered_response="the peer's complete early response"
  if start_peer S13-buffered "$server_cert" "$server_key" --mode truncate \
    --plaintext "$buffered_response"; then
    invoke_case S13-buffered --ca "$ca_cert" --peer-port "$peer_port" \
      --buffered-response "$buffered_response"
  fi
  stop_peer
fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = S13-idle ]; then
  if start_peer S13-idle "$server_cert" "$server_key" --mode echo; then
    invoke_case S13-idle --ca "$ca_cert" --peer-port "$peer_port"
  fi
  stop_peer
fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = S13-abort ]; then
  if start_peer S13-abort "$server_cert" "$server_key" --mode truncate --plaintext ""; then
    invoke_case S13-abort --ca "$ca_cert" --peer-port "$peer_port"
  fi
  stop_peer
fi
# The peer's own SSL_read refuses a ChangeCipherSpec sent after the TLS 1.2 handshake with a fatal alert;
# the public session observes that peer-stated alert rather than injected bytes.
if [ "$filter_set" -eq 0 ] || [ "$filter" = S13-other-alert ]; then
  if start_peer S13-other-alert "$server_cert" "$server_key" --mode echo \
    --min-proto tls1.2 --max-proto tls1.2; then
    invoke_case S13-other-alert --ca "$ca_cert" --peer-port "$peer_port"
  fi
  stop_peer
fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = S13-record ]; then
  invoke_case S13-record --ca "$ca_cert"
fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = S13-released ]; then
  invoke_case S13-released --ca "$ca_cert"
fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = S13-abandoned ]; then
  invoke_case S13-abandoned --ca "$ca_cert"
fi

# S11: the optional client identity. The setup, loading, and status cases need no peer; the key-check case
# uses the peer's raw byte-count mode; S11-mtls talks to three strict peers in one invocation so its valid
# identity control and its no-identity branches share one run and one set of generated credentials.
if [ "$filter_set" -eq 0 ] || [ "$filter" = S11-incomplete-pair ]; then
  invoke_case S11-incomplete-pair --ca "$ca_cert" --client-cert "$client_cert" \
    --client-key "$client_key"
fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = S11-cert-load ]; then
  invoke_case S11-cert-load --ca "$ca_cert" --client-cert "$client_cert" \
    --client-key "$client_key" --bad-cert "$client_bad_cert"
fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = S11-key-load ]; then
  invoke_case S11-key-load --ca "$ca_cert" --client-cert "$client_cert" \
    --client-key "$client_key" --bad-key "$client_bad_key"
fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = S11-identity-status ]; then
  invoke_case S11-identity-status --ca "$ca_cert" --client-cert "$client_cert" \
    --client-key "$client_key"
fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = S11-key-check ]; then
  if start_peer S11-key-check "$server_cert" "$server_key" --mode count-bytes; then
    invoke_case S11-key-check --ca "$ca_cert" --client-cert "$client_cert" \
      --client-key "$client_key" --other-key "$client_other_key" --peer-port "$peer_port"
  fi
  stop_peer

  # The public invocation above proves the detector reports zero and a positive count. These local raw-client
  # controls prove the same detector tells an orderly end from an interrupted or failed read: a genuine EOF
  # with bytes and with none reports its exact count, a one-shot injected EINTR is retried and then counted,
  # and a receive that hits the peer's own timeout fails with connection context and no count line for it.
  raw_client_source="$tmp/raw-count-client.c"
  raw_client_binary="$tmp/raw-count-client"
  shim_source="$tmp/eintr-shim.c"
  shim_binary="$tmp/eintr-shim.so"
  cat >"$raw_client_source" <<'RAW_CLIENT'
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static int read_payload(const char *path, unsigned char **data, size_t *length) {
  int fd = open(path, O_RDONLY);
  if (fd < 0) {
    return 0;
  }
  size_t capacity = 4096;
  size_t used = 0;
  unsigned char *buffer = malloc(capacity);
  if (buffer == NULL) {
    close(fd);
    return 0;
  }
  for (;;) {
    if (used == capacity) {
      capacity *= 2;
      unsigned char *grown = realloc(buffer, capacity);
      if (grown == NULL) {
        free(buffer);
        close(fd);
        return 0;
      }
      buffer = grown;
    }
    ssize_t gotten = read(fd, buffer + used, capacity - used);
    if (gotten < 0) {
      if (errno == EINTR) {
        continue;
      }
      free(buffer);
      close(fd);
      return 0;
    }
    if (gotten == 0) {
      break;
    }
    used += (size_t)gotten;
  }
  close(fd);
  *data = buffer;
  *length = used;
  return 1;
}

int main(int argc, char **argv) {
  if (argc != 4) {
    fprintf(stderr, "raw-count-client: usage: <port> <payload> eof|stall\n");
    return 2;
  }
  const char *port_text = argv[1];
  const char *payload_path = argv[2];
  const char *mode = argv[3];
  int close_write_side;
  if (strcmp(mode, "eof") == 0) {
    close_write_side = 1;
  } else if (strcmp(mode, "stall") == 0) {
    close_write_side = 0;
  } else {
    fprintf(stderr, "raw-count-client: unknown mode %s\n", mode);
    return 2;
  }

  char *end = NULL;
  unsigned long port = strtoul(port_text, &end, 10);
  if (end == port_text || *end != '\0' || port < 1 || port > 65535) {
    fprintf(stderr, "raw-count-client: invalid port %s\n", port_text);
    return 2;
  }

  unsigned char *payload = NULL;
  size_t length = 0;
  if (!read_payload(payload_path, &payload, &length)) {
    fprintf(stderr, "raw-count-client: cannot read payload %s: %s\n", payload_path, strerror(errno));
    return 2;
  }

  int connection = socket(AF_INET, SOCK_STREAM, 0);
  if (connection < 0) {
    fprintf(stderr, "raw-count-client: socket failed: %s\n", strerror(errno));
    free(payload);
    return 3;
  }
  struct timeval receive_timeout = {.tv_sec = 60, .tv_usec = 0};
  setsockopt(connection, SOL_SOCKET, SO_RCVTIMEO, &receive_timeout, sizeof receive_timeout);

  struct sockaddr_in address;
  memset(&address, 0, sizeof address);
  address.sin_family = AF_INET;
  address.sin_port = htons((uint16_t)port);
  if (inet_pton(AF_INET, "127.0.0.1", &address.sin_addr) != 1) {
    fprintf(stderr, "raw-count-client: cannot encode loopback\n");
    close(connection);
    free(payload);
    return 3;
  }
  if (connect(connection, (struct sockaddr *)&address, sizeof address) != 0) {
    fprintf(stderr, "raw-count-client: connect failed: %s\n", strerror(errno));
    close(connection);
    free(payload);
    return 3;
  }

  size_t offset = 0;
  while (offset < length) {
    ssize_t sent = send(connection, payload + offset, length - offset, MSG_NOSIGNAL);
    if (sent < 0) {
      if (errno == EINTR) {
        continue;
      }
      fprintf(stderr, "raw-count-client: send failed: %s\n", strerror(errno));
      close(connection);
      free(payload);
      return 4;
    }
    offset += (size_t)sent;
  }
  free(payload);
  if (close_write_side && shutdown(connection, SHUT_WR) != 0) {
    fprintf(stderr, "raw-count-client: shutdown failed: %s\n", strerror(errno));
    close(connection);
    return 4;
  }

  unsigned char buffer[4096];
  for (;;) {
    ssize_t gotten = recv(connection, buffer, sizeof buffer, 0);
    if (gotten > 0) {
      if (fwrite(buffer, 1, (size_t)gotten, stdout) != (size_t)gotten) {
        fprintf(stderr, "raw-count-client: write to stdout failed\n");
        close(connection);
        return 4;
      }
      continue;
    }
    if (gotten < 0 && errno == EINTR) {
      continue;
    }
    if (gotten < 0 && errno == ECONNRESET) {
      break;
    }
    if (gotten < 0) {
      fprintf(stderr, "raw-count-client: recv failed: %s\n", strerror(errno));
      close(connection);
      return 4;
    }
    break;
  }
  if (fflush(stdout) != 0) {
    close(connection);
    return 4;
  }
  close(connection);
  return 0;
}
RAW_CLIENT
  cat >"$shim_source" <<'EINTR_SHIM'
#define _GNU_SOURCE

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

ssize_t recv(int socket, void *buffer, size_t length, int flags) {
  static ssize_t (*real_recv)(int, void *, size_t, int) = NULL;
  static int injected = 0;
  if (real_recv == NULL) {
    real_recv = (ssize_t (*)(int, void *, size_t, int))dlsym(RTLD_NEXT, "recv");
    if (real_recv == NULL) {
      errno = ENOSYS;
      return -1;
    }
  }
  if (!injected) {
    injected = 1;
    const char *marker = getenv("SC_PEER_EINTR_MARKER");
    if (marker != NULL) {
      int fd = open(marker, O_WRONLY | O_CREAT | O_TRUNC, 0600);
      if (fd >= 0) {
        static const char note[] = "INJECTED_EINTR\n";
        ssize_t written = write(fd, note, sizeof note - 1);
        (void)written;
        close(fd);
      }
    }
    errno = EINTR;
    return -1;
  }
  return real_recv(socket, buffer, length, flags);
}
EINTR_SHIM
  printf 'abcdef' >"$tmp/count-six.bin"
  printf 'eintr!!' >"$tmp/count-seven.bin"
  : >"$tmp/count-empty.bin"

  if ! "${CC:-cc}" -O2 -Wall -Wextra -o "$raw_client_binary" "$raw_client_source" \
    >"$tmp/raw-client-build.log" 2>&1; then
    harness_problem "S11-key-check: could not build the raw count client"
    sed 's/^/    /' "$tmp/raw-client-build.log" >&2
  elif ! "${CC:-cc}" -O2 -Wall -Wextra -shared -fPIC -o "$shim_binary" "$shim_source" -ldl \
    >"$tmp/eintr-shim-build.log" 2>&1; then
    harness_problem "S11-key-check: could not build the EINTR shim"
    sed 's/^/    /' "$tmp/eintr-shim-build.log" >&2
  else
    # A genuine write-side end is orderly EOF: the six-byte connection reports exactly six and the
    # immediately-ended control reports exactly zero, both through one peer's detector.
    eof_reasons=()
    if start_control_peer S11-key-check-eof "$server_cert" "$server_key"; then
      eof_port=$control_port
      eof_status=0
      run_raw_client "$eof_port" "$tmp/count-six.bin" eof "$tmp/eof-six.out" "$tmp/eof-six.err" ||
        eof_reasons+=("the six-byte client did not finish cleanly: $(tr -d '\n' <"$tmp/eof-six.err")")
      run_raw_client "$eof_port" "$tmp/count-empty.bin" eof "$tmp/eof-zero.out" "$tmp/eof-zero.err" ||
        eof_reasons+=("the empty client did not finish cleanly: $(tr -d '\n' <"$tmp/eof-zero.err")")
      wait "$control_pid" || eof_status=$?
      eof_six=$(cat "$tmp/eof-six.out")
      eof_zero=$(cat "$tmp/eof-zero.out")
      if [ "$eof_status" -ne 0 ]; then
        eof_reasons+=("the genuine-EOF peer exited $eof_status, expected 0")
      fi
      if [ "$eof_six" != "connection=1 bytes=6" ]; then
        eof_reasons+=("connection 1 reported '$eof_six', expected 'connection=1 bytes=6'")
      fi
      if [ "$eof_zero" != "connection=2 bytes=0" ]; then
        eof_reasons+=("connection 2 reported '$eof_zero', expected 'connection=2 bytes=0'")
      fi
      record_control genuine-eof "${eof_reasons[@]}"
    else
      harness_problem "S11-key-check: the genuine-EOF control peer did not start"
    fi

    # The shim returns -1/EINTR on the peer's first recv and delegates afterwards. The marker proves the shim
    # was loaded and fired; the exact count proves the peer retried rather than folding the interruption into
    # an orderly end or losing the bytes that followed it.
    eintr_reasons=()
    eintr_marker="$tmp/eintr-marker"
    rm -f "$eintr_marker"
    if start_control_peer S11-key-check-eintr "$server_cert" "$server_key" "$shim_binary" "$eintr_marker"; then
      eintr_port=$control_port
      eintr_status=0
      run_raw_client "$eintr_port" "$tmp/count-seven.bin" eof "$tmp/eintr-seven.out" "$tmp/eintr-seven.err" ||
        eintr_reasons+=("the seven-byte client did not finish cleanly: $(tr -d '\n' <"$tmp/eintr-seven.err")")
      run_raw_client "$eintr_port" "$tmp/count-empty.bin" eof "$tmp/eintr-empty.out" "$tmp/eintr-empty.err" ||
        eintr_reasons+=("the empty client did not finish cleanly: $(tr -d '\n' <"$tmp/eintr-empty.err")")
      wait "$control_pid" || eintr_status=$?
      if [ ! -s "$eintr_marker" ] || ! grep -q 'INJECTED_EINTR' "$eintr_marker"; then
        eintr_reasons+=("the EINTR shim recorded no injection marker at $eintr_marker")
      fi
      eintr_seven=$(cat "$tmp/eintr-seven.out")
      eintr_empty=$(cat "$tmp/eintr-empty.out")
      if [ "$eintr_status" -ne 0 ]; then
        eintr_reasons+=("the EINTR peer exited $eintr_status, expected 0")
      fi
      if [ "$eintr_seven" != "connection=1 bytes=7" ]; then
        eintr_reasons+=("connection 1 reported '$eintr_seven', expected 'connection=1 bytes=7' after the EINTR retry")
      fi
      if [ "$eintr_empty" != "connection=2 bytes=0" ]; then
        eintr_reasons+=("connection 2 reported '$eintr_empty', expected 'connection=2 bytes=0'")
      fi
      record_control eintr-retry "${eintr_reasons[@]}"
    else
      harness_problem "S11-key-check: the EINTR control peer did not start"
    fi

    # A client that stays open past the peer's own receive timeout must not be reported as an orderly end: the
    # peer fails with connection context, its receive-error status 4, and no count line for that connection.
    timeout_reasons=()
    if start_control_peer S11-key-check-timeout "$server_cert" "$server_key"; then
      timeout_port=$control_port
      timeout_status=0
      run_raw_client "$timeout_port" "$tmp/count-empty.bin" stall "$tmp/timeout.out" "$tmp/timeout.err" ||
        timeout_reasons+=("the stalled client did not finish cleanly: $(tr -d '\n' <"$tmp/timeout.err")")
      wait "$control_pid" || timeout_status=$?
      timeout_report=$(cat "$tmp/timeout.out")
      case $timeout_report in
      *"connection=1 bytes="*)
        timeout_reasons+=("the stalled connection received a normal count line '$timeout_report'")
        ;;
      esac
      if [ "$timeout_status" -ne 4 ]; then
        timeout_reasons+=("the timeout peer exited $timeout_status, expected peer status 4 for its receive failure")
      fi
      if ! grep -q 'connection 1' "$control_stderr"; then
        timeout_reasons+=("the timeout peer's stderr did not name connection 1: $(tr -d '\n' <"$control_stderr")")
      fi
      record_control timeout "${timeout_reasons[@]}"
    else
      harness_problem "S11-key-check: the timeout control peer did not start"
    fi
  fi
fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = S11-mtls ]; then
  identity_port=""
  no_identity_port=""
  tls12_port=""
  if start_extra_peer S11-mtls-identity "$server_cert" "$server_key" \
    --mode report-subject --min-proto tls1.3 --max-proto tls1.3 \
    --require-client-cert "$client_ca"; then
    identity_port=$extra_port
    if start_extra_peer S11-mtls-no-identity "$server_cert" "$server_key" \
      --mode echo --min-proto tls1.3 --max-proto tls1.3 \
      --require-client-cert "$client_ca"; then
      no_identity_port=$extra_port
      if start_extra_peer S11-mtls-tls12 "$server_cert" "$server_key" \
        --mode echo --min-proto tls1.2 --max-proto tls1.2 \
        --require-client-cert "$client_ca"; then
        tls12_port=$extra_port
        invoke_case S11-mtls --ca "$ca_cert" --client-cert "$client_cert" \
          --client-key "$client_key" --peer-port "$identity_port" \
          --peer-port-no-identity "$no_identity_port" --peer-port-tls12 "$tls12_port"
      fi
    fi
  fi
  stop_extra_peers
fi

# S14: post-handshake authentication is opt-in. The peer requests the identity only after the initial
# handshake, compares the exact request bytes before asking in the after-data case, and reports the subject of
# the certificate it verified. The opt-out case runs a default-off client and an enabled client with the same
# on-wire detector in one invocation.
pha_request="post-handshake-request-before-identity"
if [ "$filter_set" -eq 0 ] || [ "$filter" = S14-after-data ]; then
  if start_peer S14-after-data "$server_cert" "$server_key" \
    --mode pha-after-data --min-proto tls1.3 --max-proto tls1.3 \
    --require-client-cert "$client_ca" --plaintext "$pha_request"; then
    invoke_case S14-after-data --ca "$ca_cert" --client-cert "$client_cert" \
      --client-key "$client_key" --peer-port "$peer_port" --request "$pha_request"
  fi
  stop_peer
fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = S14-before-data ]; then
  if start_peer S14-before-data "$server_cert" "$server_key" \
    --mode pha-before-data --min-proto tls1.3 --max-proto tls1.3 \
    --require-client-cert "$client_ca" --plaintext "$pha_request"; then
    invoke_case S14-before-data --ca "$ca_cert" --client-cert "$client_cert" \
      --client-key "$client_key" --peer-port "$peer_port" --request "$pha_request"
  fi
  stop_peer
fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = S14-no-identity ]; then
  if start_peer S14-no-identity "$server_cert" "$server_key" \
    --mode pha-no-identity --min-proto tls1.3 --max-proto tls1.3 \
    --require-client-cert "$client_ca"; then
    invoke_case S14-no-identity --ca "$ca_cert" --peer-port "$peer_port"
  fi
  stop_peer
fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = S14-opt-out ]; then
  pha_control_port=""
  if start_extra_peer S14-opt-out-control "$server_cert" "$server_key" \
    --mode pha-status --min-proto tls1.3 --max-proto tls1.3 \
    --require-client-cert "$client_ca"; then
    pha_control_port=$extra_port
    if start_peer S14-opt-out "$server_cert" "$server_key" \
      --mode pha-status --min-proto tls1.3 --max-proto tls1.3 \
      --require-client-cert "$client_ca"; then
      invoke_case S14-opt-out --ca "$ca_cert" --client-cert "$client_cert" \
        --client-key "$client_key" --peer-port "$peer_port" \
        --peer-port-pha-control "$pha_control_port"
    fi
    stop_peer
  fi
  stop_extra_peers
fi

# S15: the platform trust store. Each case runs with exactly the `SSL_CERT_FILE` and `SSL_CERT_DIR` it names
# (`-` leaves a variable unset), and the driver's own values are restored afterwards. The hashed directory holds
# only the suite CA under its OpenSSL subject-hash name, and the absent paths are proved absent here.
invoke_with_store() {
  local file=$1
  local dir=$2
  shift 2
  local file_was_set=${SSL_CERT_FILE+set}
  local file_was=${SSL_CERT_FILE-}
  local dir_was_set=${SSL_CERT_DIR+set}
  local dir_was=${SSL_CERT_DIR-}
  unset SSL_CERT_FILE SSL_CERT_DIR
  if [ "$file" != - ]; then
    export SSL_CERT_FILE=$file
  fi
  if [ "$dir" != - ]; then
    export SSL_CERT_DIR=$dir
  fi
  invoke_case "$@"
  unset SSL_CERT_FILE SSL_CERT_DIR
  if [ -n "$file_was_set" ]; then
    export SSL_CERT_FILE=$file_was
  fi
  if [ -n "$dir_was_set" ]; then
    export SSL_CERT_DIR=$dir_was
  fi
}
absent_store_file="$tmp/store-absent.pem"
absent_store_dir="$tmp/store-absent.d"
hashed_store_dir="$tmp/store-hashed.d"
unusable_store="$tmp/store-unusable.pem"
if [ "$filter_set" -eq 0 ] || [ "${filter#S15-}" != "$filter" ]; then
  if [ -e "$absent_store_file" ] || [ -e "$absent_store_dir" ]; then
    printf 'suite: an absent trust-store path under %s already exists\n' "$tmp" >&2
    exit 2
  fi
  if ! ca_hash=$(openssl x509 -hash -noout -in "$ca_cert") || [ -z "$ca_hash" ] ||
    ! mkdir "$hashed_store_dir" || ! cp -- "$ca_cert" "$hashed_store_dir/$ca_hash.0"; then
    printf 'suite: could not prepare the hashed trust-store directory %s\n' "$hashed_store_dir" >&2
    exit 2
  fi
fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = S15-env-file ]; then
  if start_peer S15-env-file "$server_cert" "$server_key" --mode echo; then
    invoke_with_store "$ca_cert" - S15-env-file --peer-port "$peer_port"
  fi
  stop_peer
fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = S15-env-dir ]; then
  if start_peer S15-env-dir "$server_cert" "$server_key" --mode echo; then
    invoke_with_store - "$absent_store_dir:$hashed_store_dir" S15-env-dir --peer-port "$peer_port"
  fi
  stop_peer
fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = S15-no-store ]; then
  if start_peer S15-no-store "$server_cert" "$server_key" --mode echo; then
    invoke_with_store "$absent_store_file" "$absent_store_dir" S15-no-store --ca "$ca_cert" \
      --peer-port "$peer_port"
  fi
  stop_peer
fi
if [ "$filter_set" -eq 0 ] || [ "$filter" = S15-unusable-store ]; then
  printf 'not a PEM certificate\n' >"$unusable_store"
  if start_peer S15-unusable-store "$server_cert" "$server_key" --mode echo; then
    invoke_with_store "$unusable_store" "$unusable_store" S15-unusable-store --ca "$ca_cert" \
      --peer-port "$peer_port"
  fi
  stop_peer
fi

# S16 runs the case with neither store variable set, as the fallback requires, and with the trust shim injected
# by the platform's loader: `LD_PRELOAD` on Linux and `DYLD_INSERT_LIBRARIES` on Darwin. The shim hides the
# binary's compiled-in default file and points the first distribution bundle at the suite CA, recording each
# decision. The case process alone counts: on Linux `timeout` wraps the invocation and the shim loads into it
# too, so every event names the process that recorded it. On Darwin the shim is a fat library, because the
# arm64 case process and the arm64e system `timeout` each load their own slice.
#
# `s16_platform` and `s16_loader_var` name the host interposer and its injection variable. A host that is
# neither Linux nor Darwin leaves `s16_platform` empty, so S16 reports a harness error rather than a skip.
case $(uname -s) in
Linux)
  s16_platform=linux
  s16_loader_var=LD_PRELOAD
  ;;
Darwin)
  s16_platform=darwin
  s16_loader_var=DYLD_INSERT_LIBRARIES
  ;;
*)
  s16_platform=""
  s16_loader_var=LD_PRELOAD
  ;;
esac

invoke_with_trust_shim() {
  local shim=$1
  local marker=$2
  local hidden=$3
  local bundle=$4
  local ca=$5
  shift 5
  local file_was_set=${SSL_CERT_FILE+set}
  local file_was=${SSL_CERT_FILE-}
  local dir_was_set=${SSL_CERT_DIR+set}
  local dir_was=${SSL_CERT_DIR-}
  local loader=$s16_loader_var
  local loader_was_set=0
  local loader_was=""
  if [ -n "${!loader+set}" ]; then
    loader_was_set=1
    loader_was=${!loader}
  fi
  unset SSL_CERT_FILE SSL_CERT_DIR
  export "$loader=$shim"
  export SC_TRUST_MARKER=$marker SC_TRUST_HIDE_FILE=$hidden SC_TRUST_REDIRECT=$bundle SC_TRUST_CA=$ca
  invoke_case "$@"
  unset "$loader" SC_TRUST_MARKER SC_TRUST_HIDE_FILE SC_TRUST_REDIRECT SC_TRUST_CA
  if [ "$loader_was_set" -eq 1 ]; then
    export "$loader=$loader_was"
  fi
  if [ -n "$file_was_set" ]; then
    export SSL_CERT_FILE=$file_was
  fi
  if [ -n "$dir_was_set" ]; then
    export SSL_CERT_DIR=$dir_was
  fi
}

# Whether the shim recorded exactly this complete event line for the case process. The whole line is matched,
# so each assertion binds the event to its operands: the requested path for a suppression, and both the
# requested distribution bundle and the suite CA for a redirect.
shim_recorded() {
  local marker=$1
  local line=$2
  [ -s "$marker" ] && grep -Fxq -- "$line" "$marker"
}

# S16: the binary's compiled-in OpenSSL store is where the linked OpenSSL was built, so its default file is
# derived from that OpenSSL and hidden by the shim. The first distribution bundle in the bridge's list is
# redirected to the suite CA, so a verified peer can only come from that fallback. Linux injects the shim with
# `LD_PRELOAD`; Darwin injects it with `DYLD_INSERT_LIBRARIES` and interposes `fopen` through dyld's
# `__DATA,__interpose` section. A host whose toolchain cannot build or load the shim reports a harness error.
if [ "$filter_set" -eq 0 ] || [ "$filter" = S16-fallback ]; then
  if [ -z "$s16_platform" ]; then
    if [ "$filter_set" -eq 1 ]; then
      harness_problem "S16-fallback: the case needs Linux or Darwin and this host is $(uname -s)"
    else
      printf 'suite: S16-fallback needs Linux or Darwin; not run on %s\n' "$(uname -s)"
    fi
  elif ! command -v strings >/dev/null 2>&1; then
    harness_problem "S16-fallback: strings is not on PATH, so the compiled-in store path cannot be derived"
  else
    s16_shim_source="$tmp/s16-trust-shim.c"
    s16_marker="$tmp/s16-trust-marker"
    s16_bundle=/etc/ssl/certs/ca-certificates.crt
    if [ "$s16_platform" = darwin ]; then
      s16_shim_binary="$tmp/s16-trust-shim.dylib"
    else
      s16_shim_binary="$tmp/s16-trust-shim.so"
    fi
    s16_openssldir=$(strings -a "$binary" | sed -n 's/^OPENSSLDIR: "\(.*\)"$/\1/p' | head -n 1)
    if [ -z "$s16_openssldir" ]; then
      harness_problem "S16-fallback: $binary carries no OPENSSLDIR line to derive the compiled-in store from"
    else
      s16_hidden="$s16_openssldir/cert.pem"
      cat >"$s16_shim_source" <<'S16_TRUST_SHIM'
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _GNU_SOURCE
#endif

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <mach-o/dyld.h>
#endif

/* Record one event as `<kind> <process> [<path> [<target>]]`, so the driver can tell which process decided
   what. The process name comes from the executable the loader started: on Linux the shim loads into the
   `timeout` wrapper as well as into the case itself, and on Darwin it loads into the wrapper's arm64e slice
   and the case's arm64 slice. */
static void s16_event(const char *kind, const char *path, const char *target) {
  const char *marker = getenv("SC_TRUST_MARKER");
  if (marker == NULL) {
    return;
  }
  char self[4096];
  const char *name = "unknown";
#if defined(__APPLE__)
  uint32_t length = (uint32_t)sizeof self;
  if (_NSGetExecutablePath(self, &length) == 0) {
    const char *slash = strrchr(self, '/');
    name = slash == NULL ? self : slash + 1;
  }
#else
  ssize_t length = readlink("/proc/self/exe", self, sizeof self - 1);
  if (length > 0) {
    self[length] = '\0';
    const char *slash = strrchr(self, '/');
    name = slash == NULL ? self : slash + 1;
  }
#endif
  char line[768];
  int wrote;
  if (path == NULL) {
    wrote = snprintf(line, sizeof line, "%s %s\n", kind, name);
  } else if (target == NULL) {
    wrote = snprintf(line, sizeof line, "%s %s %s\n", kind, name, path);
  } else {
    wrote = snprintf(line, sizeof line, "%s %s %s %s\n", kind, name, path, target);
  }
  if (wrote <= 0) {
    return;
  }
  int fd = open(marker, O_WRONLY | O_CREAT | O_APPEND, 0600);
  if (fd < 0) {
    return;
  }
  size_t size = (size_t)wrote < sizeof line ? (size_t)wrote : sizeof line - 1;
  ssize_t ignored = write(fd, line, size);
  (void)ignored;
  close(fd);
}

__attribute__((constructor)) static void s16_loaded(void) {
  s16_event("loaded", NULL, NULL);
}

/* The path OpenSSL asked to open, mapped to what this process should actually open. A hidden path reports no
   file, which is what a host without the compiled-in store looks like; the redirected path becomes the bundle
   that stands in for it. */
static const char *s16_map(const char *path, int *hide) {
  *hide = 0;
  if (path == NULL) {
    return path;
  }
  const char *hidden = getenv("SC_TRUST_HIDE_FILE");
  if (hidden != NULL && strcmp(path, hidden) == 0) {
    s16_event("suppressed", path, NULL);
    *hide = 1;
    return NULL;
  }
  const char *from = getenv("SC_TRUST_REDIRECT");
  const char *to = getenv("SC_TRUST_CA");
  if (from != NULL && to != NULL && strcmp(path, from) == 0) {
    s16_event("redirected", path, to);
    return to;
  }
  return path;
}

#if defined(__APPLE__)
/* Darwin has no ELF preload: dyld replaces each binding listed in the __DATA,__interpose section. The
   replacement is a local symbol, so it cannot collide with libSystem's.
   The SDK's `fopen` alias names `_fopen$DARWIN_EXTSN`, but OpenSSL imports the plain `_fopen` symbol, so the
   plain symbol is the one interposed; interposing the alias would leave every library open untouched. macOS
   exports no fopen64, so only the one symbol is interposed. */
extern FILE *s16_system_fopen(const char *path, const char *mode) __asm("_fopen");

#define S16_INTERPOSE(replacement, replacee)                                      \
  __attribute__((used)) static struct {                                           \
    const void *replacement;                                                      \
    const void *replacee;                                                         \
  } _s16_interpose_##replacee __attribute__((section("__DATA,__interpose"))) = {  \
      (const void *)(unsigned long)&(replacement),                                \
      (const void *)(unsigned long)&(replacee),                                   \
  }

/* dyld leaves the inserted library's own binding at the displaced implementation, so the declared symbol is
   the one to call. dlsym(RTLD_NEXT, "fopen") is not usable here: the SDK alias and dyld's interposition of
   libSystem's dlsym hand back another or a recursive pointer. */
static FILE *s16_fopen(const char *path, const char *mode) {
  int hide = 0;
  const char *mapped = s16_map(path, &hide);
  if (hide) {
    errno = ENOENT;
    return NULL;
  }
  return s16_system_fopen(mapped, mode);
}

S16_INTERPOSE(s16_fopen, s16_system_fopen);
#else
static FILE *s16_open(const char *symbol, const char *path, const char *mode) {
  FILE *(*next)(const char *, const char *) =
    (FILE *(*)(const char *, const char *))dlsym(RTLD_NEXT, symbol);
  if (next == NULL) {
    errno = ENOSYS;
    return NULL;
  }
  int hide = 0;
  const char *mapped = s16_map(path, &hide);
  if (hide) {
    errno = ENOENT;
    return NULL;
  }
  return next(mapped, mode);
}

FILE *fopen(const char *path, const char *mode) {
  return s16_open("fopen", path, mode);
}

FILE *fopen64(const char *path, const char *mode) {
  return s16_open("fopen64", path, mode);
}
#endif
S16_TRUST_SHIM
      s16_shim_built=0
      if [ "$s16_platform" = darwin ]; then
        "${CC:-cc}" -O2 -Wall -Wextra -dynamiclib -arch arm64 -arch arm64e \
          -o "$s16_shim_binary" "$s16_shim_source" >"$tmp/s16-trust-shim-build.log" 2>&1 &&
          s16_shim_built=1
      else
        "${CC:-cc}" -O2 -Wall -Wextra -shared -fPIC \
          -o "$s16_shim_binary" "$s16_shim_source" -ldl >"$tmp/s16-trust-shim-build.log" 2>&1 &&
          s16_shim_built=1
      fi
      if [ "$s16_shim_built" -eq 0 ]; then
        harness_problem "S16-fallback: could not build the trust shim"
        sed 's/^/    /' "$tmp/s16-trust-shim-build.log" >&2
      elif start_peer S16-fallback "$server_cert" "$server_key" --mode echo; then
        s16_passed_before=$case_passed
        rm -f "$s16_marker"
        invoke_with_trust_shim "$s16_shim_binary" "$s16_marker" "$s16_hidden" "$s16_bundle" \
          "$ca_cert" S16-fallback --peer-port "$peer_port"
        if ! shim_recorded "$s16_marker" "loaded tls-contract"; then
          harness_problem "S16-fallback: the trust shim recorded no load for tls-contract"
        fi
        if ! shim_recorded "$s16_marker" "suppressed tls-contract $s16_hidden"; then
          harness_problem "S16-fallback: the trust shim did not suppress the compiled-in default file $s16_hidden"
        fi
        if [ "$case_passed" -gt "$s16_passed_before" ] &&
          ! shim_recorded "$s16_marker" "redirected tls-contract $s16_bundle $ca_cert"; then
          harness_problem "S16-fallback: the case passed without redirecting $s16_bundle to $ca_cert"
        fi
        if [ -s "$s16_marker" ]; then
          printf 'suite: S16-fallback trust shim events: %s\n' \
            "$(tr '\n' ';' <"$s16_marker" | sed 's/;$//')"
        else
          printf 'suite: S16-fallback trust shim recorded no events\n'
        fi
        stop_peer
      fi
    fi
  fi
fi

# The bridge driver owns C1-C8 and their same-run positive controls; it runs unchanged as its own group. Its
# own exit status distinguishes a case failure from a harness failure.
if [ "$filter_set" -eq 0 ]; then
  bridge_status=0
  if bash "$bridge_runner"; then
    bridge_label=passed
  else
    bridge_status=$?
    if [ "$bridge_status" -eq 1 ]; then
      bridge_label=failed
    else
      bridge_label="could not run"
      harness_errors=$((harness_errors + 1))
    fi
  fi
fi

# The handshake runner owns the record-free handshake contract cases H1-H8, H10-H16, H18-H31; it runs as its own group,
# whose exit status distinguishes a case failure from a harness failure.
if [ "$filter_set" -eq 0 ]; then
  handshake_status=0
  if bash "$handshake_runner"; then
    handshake_label=passed
  else
    handshake_status=$?
    if [ "$handshake_status" -eq 1 ]; then
      handshake_label=failed
    else
      handshake_label="could not run"
      harness_errors=$((harness_errors + 1))
    fi
  fi
fi

if [ "$filter_set" -eq 1 ]; then
  printf 'suite: %d case(s), %d passed, %d failed, %d harness error(s); filtered case %s\n' \
    "$cases" "$case_passed" "$case_failed" "$harness_errors" "$filter"
else
  printf 'suite: %d case(s), %d passed, %d failed, %d harness error(s); bridge group %s; handshake group %s\n' \
    "$cases" "$case_passed" "$case_failed" "$harness_errors" "$bridge_label" "$handshake_label"
fi

if [ "$harness_errors" -gt 0 ]; then
  exit 2
fi
if [ "$case_failed" -gt 0 ]; then
  exit 1
fi
if [ "$filter_set" -eq 1 ]; then
  exit 0
fi
if [ "$bridge_label" != passed ]; then
  exit 1
fi
if [ "$handshake_label" != passed ]; then
  exit 1
fi
exit 0
