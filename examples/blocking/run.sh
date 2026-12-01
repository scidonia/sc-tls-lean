#!/usr/bin/env bash
#
# The reference blocking pump's exchange driver.
#
# Generates fresh credentials under a temporary directory, builds the fixture peer from
# `fixtures/bridge/peer.c` without modifying it, and runs the already-built `blockingPump`
# executable twice: once against an echo peer and once against a peer that sends plaintext and
# drops the transport. The pump's standard input and output are the two directions of one TCP
# connection to the peer, opened with Bash's `/dev/tcp`; the pump itself opens no socket.
#
# The echo case must exit 0, report that the echoed plaintext equals the request, and name
# `policy cleanEnd`. The truncate case must exit 1 and name `read refused truncated; policy
# truncated`. Both cases use the same plaintext: it is the request the echo peer returns and the
# message the truncate peer sends before it ends the stream. The truncate exchange sends no
# request because that peer drops the transport after its own write, so a client write could
# reach a closed socket and reset the connection before its plaintext is read; observing that
# plaintext and the truncation is the case's point.
#
# Every generated credential, the compiled peer, and the captured output live under the temporary
# directory created by this run and removed by its exit trap. Nothing is written into the
# repository.
#
# Usage:
#   examples/blocking/run.sh
#
# Run it through the flake so the pinned toolchain and OpenSSL are the ones the package uses:
#   nix develop -c lake build blockingPump
#   nix develop -c bash examples/blocking/run.sh
#
# Exit status: 0 both exchanges passed; 1 an exchange failed; 2 the harness could not run.

set -u -o pipefail
export LC_ALL=C

case ${BASH_SOURCE[0]} in
*/*) script_dir=${BASH_SOURCE[0]%/*} ;;
*) script_dir=. ;;
esac
here=$(CDPATH='' cd -- "$script_dir" && pwd) || {
  printf 'harness: cannot resolve the script directory\n' >&2
  exit 2
}
root=$(CDPATH='' cd -- "$here/../.." && pwd) || {
  printf 'harness: cannot resolve the repository root\n' >&2
  exit 2
}

binary="$root/.lake/build/bin/blockingPump"
peer_source="$root/fixtures/bridge/peer.c"

case ${1:-} in
'') ;;
-h | --help)
  printf 'usage: examples/blocking/run.sh\n'
  exit 0
  ;;
*)
  printf 'harness: unknown argument %s\n' "$1" >&2
  exit 2
  ;;
esac

if ! command -v "${CC:-cc}" >/dev/null 2>&1; then
  printf 'harness: no C compiler on PATH\n' >&2
  exit 2
fi
for tool in openssl mktemp timeout grep wc; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'harness: %s is not on PATH\n' "$tool" >&2
    exit 2
  fi
done

if [ ! -x "$binary" ]; then
  printf 'harness: %s is missing or not executable\n' "$binary" >&2
  # The backticks are literal text, not commands.
  # shellcheck disable=SC2016
  printf 'harness: build it with `nix develop -c lake build blockingPump`\n' >&2
  exit 2
fi
if [ ! -f "$peer_source" ]; then
  printf 'harness: the peer fixture %s is missing\n' "$peer_source" >&2
  exit 2
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sc-tls-blocking.XXXXXX") || {
  printf 'harness: cannot create a temporary directory\n' >&2
  exit 2
}

peer_pid=""
peer_out=""
peer_err=""
peer_port=""
cases=0
passed=0
failed=0
harness_errors=0

harness_problem() {
  harness_errors=$((harness_errors + 1))
  printf 'harness: %s\n' "$1" >&2
}

record_failure() {
  failed=$((failed + 1))
  printf 'harness: %s\n' "$1" >&2
}

stop_peer() {
  if [ -z "${peer_pid:-}" ]; then
    return 0
  fi
  local pid=$peer_pid
  peer_pid=""
  if kill -0 "$pid" 2>/dev/null; then
    kill -TERM "$pid" 2>/dev/null || true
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
      printf 'harness: could not remove the temporary directory %s; it is retained\n' "$tmp" >&2
      if [ "$status" -eq 0 ]; then
        status=2
      fi
    fi
  fi
  exit "$status"
}
trap cleanup EXIT INT TERM

# Generate the run's trust material: one authority and a leaf for `localhost`. No private key is
# committed; every file below lives under the temporary directory and is removed by the trap.
generate_credentials() {
  local dir=$1
  if ! openssl req -x509 -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/ca.key" -out "$dir/ca.crt" -days 2 \
    -subj "/CN=sc-tls blocking pump CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    >"$dir/ca.log" 2>&1; then
    harness_problem "could not generate the certificate authority"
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
    harness_problem "could not generate the localhost server certificate"
    sed 's/^/    /' "$dir/server.log" >&2
    return 1
  fi
}

if ! generate_credentials "$tmp"; then
  exit 2
fi

if ! "${CC:-cc}" -O2 -Wall -Wextra -o "$tmp/peer" "$peer_source" -lssl -lcrypto \
  >"$tmp/peer-build.log" 2>&1; then
  harness_problem "could not build the peer fixture"
  sed 's/^/    /' "$tmp/peer-build.log" >&2
  exit 2
fi

# Start one peer on an ephemeral loopback port and wait until it reports the address it bound.
start_peer() {
  local label=$1
  shift
  peer_out="$tmp/peer-$label.out"
  peer_err="$tmp/peer-$label.err"
  : >"$peer_out"
  : >"$peer_err"
  "$tmp/peer" --port 0 --cert "$tmp/server.crt" --key "$tmp/server.key" "$@" \
    >"$peer_out" 2>"$peer_err" &
  peer_pid=$!

  local waited=0
  local line=""
  while :; do
    if [ -s "$peer_out" ]; then
      IFS= read -r line <"$peer_out" || true
      case $line in
      "peer: listening 127.0.0.1:"*)
        peer_port=${line##*:}
        break
        ;;
      *)
        harness_problem "$label: unexpected peer readiness line: $line"
        return 1
        ;;
      esac
    fi
    if ! kill -0 "$peer_pid" 2>/dev/null; then
      harness_problem "$label: the peer exited before reporting readiness"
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
  printf 'harness: %s: peer pid %s bound 127.0.0.1:%s\n' "$label" "$peer_pid" "$peer_port" >&2
}

# Run the pump against the connected peer. Standard input and output are the loopback socket's two
# directions; standard error is captured because the pump's diagnostics and result line go there.
run_pump() {
  local label=$1
  local expected_status=$2
  local expected_line=$3
  shift 3

  local err="$tmp/pump-$label.err"
  local status=0
  if ! exec 9<>"/dev/tcp/127.0.0.1/$peer_port"; then
    harness_problem "$label: could not open a loopback connection to 127.0.0.1:$peer_port"
    return
  fi
  timeout 60 "$binary" "$@" <&9 >&9 9>&- 2>"$err"
  status=$?
  exec 9<&-

  if [ "$status" -eq 124 ]; then
    harness_problem "$label: the pump did not finish within 60s"
    sed 's/^/harness: pump stderr: /' "$err" >&2
    return
  fi
  if [ "$status" -eq 126 ] || [ "$status" -eq 127 ]; then
    harness_problem "$label: could not launch $binary (exit $status)"
    sed 's/^/harness: pump stderr: /' "$err" >&2
    return
  fi

  local line_count
  line_count=$(wc -l <"$err")
  line_count=${line_count// /}
  if [ "$line_count" -ne 1 ]; then
    record_failure "$label: expected one result line on stderr, got $line_count"
    sed 's/^/harness: pump stderr: /' "$err" >&2
    return
  fi
  local observed
  observed=$(grep -v '^$' "$err")
  if [ "$status" -ne "$expected_status" ]; then
    record_failure "$label: exit status $status, expected $expected_status"
    sed 's/^/harness: pump stderr: /' "$err" >&2
    return
  fi
  if [ "$observed" != "$expected_line" ]; then
    record_failure "$label: reported '$observed'"
    printf 'harness: %s: expected %s\n' "$label" "$expected_line" >&2
    return
  fi
  printf '%s\n' "$observed"
  passed=$((passed + 1))
}

# Wait for the peer to exit after its one connection and check that it ended cleanly. The peer
# exits by itself after serving a client or after its accept deadline, so this cannot wait
# indefinitely.
wait_peer() {
  local label=$1
  local status=0
  if [ -n "${peer_pid:-}" ]; then
    wait "$peer_pid" || status=$?
    peer_pid=""
  fi
  if [ "$status" -ne 0 ]; then
    harness_problem "$label: the peer exited with status $status"
  fi
  if [ -s "$peer_err" ]; then
    harness_problem "$label: the peer wrote to stderr"
    sed 's/^/harness: peer stderr: /' "$peer_err" >&2
  fi
}

message='the blocking pump echoes this request and observes a clean close'
request_bytes=$(printf '%s' "$message" | wc -c)
request_bytes=${request_bytes// /}

# The echo exchange: the peer returns the request and answers the client's close_notify with its
# own, so the pump must compare the echoed bytes and reach `policy cleanEnd`.
cases=$((cases + 1))
if start_peer echo --mode echo; then
  run_pump echo 0 \
    "blockingPump: echo ok: $request_bytes request bytes echoed and compared; policy cleanEnd" \
    --ca "$tmp/ca.crt" --request "$message"
  wait_peer echo
else
  stop_peer
fi

# The truncate exchange: the peer sends the same plaintext and drops the transport without a
# close_notify, so the pump must report a truncation and exit nonzero.
cases=$((cases + 1))
if start_peer truncate --mode truncate --plaintext "$message"; then
  run_pump truncate 1 \
    "blockingPump: truncated: $request_bytes peer plaintext bytes; read refused truncated; policy truncated" \
    --ca "$tmp/ca.crt"
  wait_peer truncate
else
  stop_peer
fi

printf 'harness: %d case(s), %d passed, %d failed, %d harness error(s)\n' \
  "$cases" "$passed" "$failed" "$harness_errors"

if [ "$harness_errors" -gt 0 ]; then
  exit 2
fi
if [ "$failed" -gt 0 ]; then
  exit 1
fi
exit 0
