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
#   tests/suite/run.sh                    the full suite and the bridge group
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
  C5 | S6-stall | S7-write-order | S9-session | S10-close | S10-refused) ;;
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

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sc-tls-suite.XXXXXX") || {
  printf 'suite: cannot create a temporary directory\n' >&2
  exit 2
}

peer_pid=""
peer_stdout=""
peer_stderr=""
peer_host=""
peer_port=""

cases=0
case_passed=0
case_failed=0
harness_errors=0

harness_problem() {
  harness_errors=$((harness_errors + 1))
  printf 'suite: %s\n' "$1" >&2
}

stop_peer() {
  if [ -z "${peer_pid:-}" ]; then
    return 0
  fi
  local pid=$peer_pid
  peer_pid=""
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

# The EXIT/INT/TERM trap invokes cleanup; shellcheck cannot see that reference.
# shellcheck disable=SC2329
cleanup() {
  local status=$?
  trap - EXIT INT TERM
  stop_peer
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
  return 0
}

if ! generate_credentials "$tmp"; then
  exit 2
fi
ca_cert="$tmp/ca.crt"
server_cert="$tmp/server.crt"
server_key="$tmp/server.key"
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

if [ "$filter_set" -eq 1 ]; then
  printf 'suite: %d case(s), %d passed, %d failed, %d harness error(s); filtered case %s\n' \
    "$cases" "$case_passed" "$case_failed" "$harness_errors" "$filter"
else
  printf 'suite: %d case(s), %d passed, %d failed, %d harness error(s); bridge group %s\n' \
    "$cases" "$case_passed" "$case_failed" "$harness_errors" "$bridge_label"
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
exit 0
