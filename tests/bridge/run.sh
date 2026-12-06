#!/usr/bin/env bash
#
# The bridge contract driver.
#
# Generates fresh credentials under a temporary directory, starts a real TLS peer on loopback for each peer
# case, and runs the conformance executable once per case with exactly that case's arguments. Each launch's
# single result line is printed and checked against its own exit status, except that an exit-0 launch which
# wrote to stderr is reported as a failure instead of echoed; every case runs even when an earlier one failed.
#
# Usage:
#   tests/bridge/run.sh              the regular contract run
#   tests/bridge/run.sh --valgrind   the same under memcheck, plus the 64-exchange leak loop
#
# Exit status: 0 every invocation passed; 1 a case failed; 2 the harness or an invocation could not run.

set -u -o pipefail
export LC_ALL=C

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd) || {
  printf 'harness: cannot resolve the script directory\n' >&2
  exit 2
}
root=$(CDPATH='' cd -- "$here/../.." && pwd) || {
  printf 'harness: cannot resolve the repository root\n' >&2
  exit 2
}

binary="$root/.lake/build/bin/tls-contract"
peer_source="$root/fixtures/bridge/peer.c"

use_valgrind=0
for argument in "$@"; do
  case $argument in
  --valgrind) use_valgrind=1 ;;
  -h | --help)
    sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
    ;;
  *)
    printf 'harness: unknown argument %s\n' "$argument" >&2
    exit 2
    ;;
  esac
done

for tool in cmp cp openssl mktemp timeout; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'harness: %s is not on PATH\n' "$tool" >&2
    exit 2
  fi
done
if ! command -v "${CC:-cc}" >/dev/null 2>&1; then
  printf 'harness: no C compiler on PATH\n' >&2
  exit 2
fi
if [ "$use_valgrind" -eq 1 ] && ! command -v valgrind >/dev/null 2>&1; then
  printf 'harness: valgrind is not on PATH\n' >&2
  exit 2
fi
if [ ! -x "$binary" ]; then
  printf 'harness: %s is missing or not executable; build the tls-contract executable first\n' \
    "$binary" >&2
  exit 2
fi
if [ ! -f "$peer_source" ]; then
  printf 'harness: the peer fixture %s is missing\n' "$peer_source" >&2
  exit 2
fi

tmp=$(mktemp -d "${TMPDIR:-/tmp}/sc-tls-bridge.XXXXXX") || {
  printf 'harness: cannot create a temporary directory\n' >&2
  exit 2
}

peer_pid=""
peer_stdout=""
peer_stderr=""
peer_host=""
peer_port=""
extra_pids=()
extra_port=""

invocations=0
passed=0
failed=0
harness_errors=0
valgrind_c1_summary_done=0

harness_problem() {
  harness_errors=$((harness_errors + 1))
  printf 'harness: %s\n' "$1" >&2
}

record_failure() {
  failed=$((failed + 1))
  printf 'harness: %s\n' "$1" >&2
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
      printf 'harness: could not remove the temporary directory %s; it is retained\n' "$tmp" >&2
      if [ "$status" -eq 0 ]; then
        status=2
      fi
    fi
  fi
  exit "$status"
}
trap cleanup EXIT INT TERM

# Generate the run's trust material: one authority, a leaf for `localhost`, a leaf for a different DNS name
# signed by the same authority, and a self-signed leaf that claims `localhost`. No private key is committed;
# every file below is created under the temporary directory and removed by the trap.
generate_credentials() {
  local dir=$1
  if ! openssl req -x509 -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/ca.key" -out "$dir/ca.crt" -days 2 \
    -subj "/CN=sc-tls bridge test CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    >"$dir/ca.log" 2>&1; then
    printf 'harness: could not generate the certificate authority\n' >&2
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
    printf 'harness: could not generate the trusted localhost leaf\n' >&2
    sed 's/^/    /' "$dir/server.log" >&2
    return 1
  fi

  printf '%s\n' \
    'basicConstraints=critical,CA:FALSE' \
    'keyUsage=critical,digitalSignature,keyEncipherment' \
    'extendedKeyUsage=serverAuth' \
    'subjectAltName=DNS:wrong.example' >"$dir/wrong.ext"
  if ! openssl req -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/wrong.key" -out "$dir/wrong.csr" \
    -subj "/CN=wrong.example" >"$dir/wrong.log" 2>&1 ||
    ! openssl x509 -req -in "$dir/wrong.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" \
      -CAcreateserial -out "$dir/wrong.crt" -days 2 -sha256 \
      -extfile "$dir/wrong.ext" >>"$dir/wrong.log" 2>&1; then
    printf 'harness: could not generate the wrong-name leaf\n' >&2
    sed 's/^/    /' "$dir/wrong.log" >&2
    return 1
  fi

  if ! openssl req -x509 -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/self.key" -out "$dir/self.crt" -days 2 \
    -subj "/CN=localhost" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
    -addext "extendedKeyUsage=serverAuth" \
    -addext "subjectAltName=DNS:localhost" >"$dir/self.log" 2>&1; then
    printf 'harness: could not generate the self-signed leaf\n' >&2
    sed 's/^/    /' "$dir/self.log" >&2
    return 1
  fi

  # The client identity is issued by its own authority, which is the only client trust anchor the strict peer
  # loads. The second private key is valid and deliberately does not match the client certificate.
  if ! openssl req -x509 -newkey rsa:2048 -nodes -sha256 \
    -keyout "$dir/client-ca.key" -out "$dir/client-ca.crt" -days 2 \
    -subj "/CN=sc-tls bridge client CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    >"$dir/client-ca.log" 2>&1; then
    printf 'harness: could not generate the client certificate authority\n' >&2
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
    printf 'harness: could not generate the client identity leaf\n' >&2
    sed 's/^/    /' "$dir/client.log" >&2
    return 1
  fi
  if ! openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
    -out "$dir/client-other.key" >"$dir/client-other.log" 2>&1; then
    printf 'harness: could not generate the second client private key\n' >&2
    sed 's/^/    /' "$dir/client-other.log" >&2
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
self_cert="$tmp/self.crt"
self_key="$tmp/self.key"
wrong_cert="$tmp/wrong.crt"
wrong_key="$tmp/wrong.key"
client_ca="$tmp/client-ca.crt"
client_cert="$tmp/client.crt"
client_key="$tmp/client.key"
client_other_key="$tmp/client-other.key"
unreadable_ca="$tmp/ca-unreadable.crt"

# The C5 refusal control is meaningful only when the driver has confirmed it itself, so every step below is
# checked and a failure is a harness error rather than a case result: the unreadable path must be a nonempty
# byte-identical copy of the run's valid CA at the moment it is made unreadable.
if ! cp -- "$ca_cert" "$unreadable_ca"; then
  printf 'harness: could not copy %s to %s\n' "$ca_cert" "$unreadable_ca" >&2
  exit 2
fi
if [ ! -f "$unreadable_ca" ]; then
  printf 'harness: the copied CA file %s is not a regular file\n' "$unreadable_ca" >&2
  exit 2
fi
if ! cmp -s -- "$ca_cert" "$unreadable_ca"; then
  printf 'harness: the copied CA file %s is not identical to %s\n' "$unreadable_ca" "$ca_cert" >&2
  exit 2
fi
ca_bytes=$(wc -c <"$ca_cert") || {
  printf 'harness: could not measure %s\n' "$ca_cert" >&2
  exit 2
}
ca_bytes=${ca_bytes// /}
copy_bytes=$(wc -c <"$unreadable_ca") || {
  printf 'harness: could not measure %s\n' "$unreadable_ca" >&2
  exit 2
}
copy_bytes=${copy_bytes// /}
if [ "$ca_bytes" -eq 0 ] || [ "$copy_bytes" -ne "$ca_bytes" ]; then
  printf 'harness: the C5 CA copy is empty or has %s bytes instead of %s\n' \
    "$copy_bytes" "$ca_bytes" >&2
  exit 2
fi
if ! cat "$ca_cert" >/dev/null; then
  printf 'harness: the valid CA file %s cannot be read\n' "$ca_cert" >&2
  exit 2
fi
if ! cat "$unreadable_ca" >/dev/null; then
  printf 'harness: the CA copy %s cannot be read before it is made unreadable\n' \
    "$unreadable_ca" >&2
  exit 2
fi
if ! chmod 000 "$unreadable_ca"; then
  printf 'harness: could not make the CA copy %s unreadable\n' "$unreadable_ca" >&2
  exit 2
fi
if cat "$unreadable_ca" >/dev/null 2>&1; then
  printf 'harness: the chmod-000 CA file %s is still readable to this process\n' "$unreadable_ca" >&2
  exit 2
fi

peer_binary="$tmp/peer"
if ! "${CC:-cc}" -O2 -Wall -Wextra -o "$peer_binary" "$peer_source" -lssl -lcrypto \
  >"$tmp/peer-build.log" 2>&1; then
  printf 'harness: could not build the peer fixture\n' >&2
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
  printf 'harness: %s peer pid %s bound %s:%s\n' \
    "$label" "$peer_pid" "$peer_host" "$peer_port"
  return 0
}

# Start one more peer for a case that talks to several in one invocation. Its pid is retained in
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
  printf 'harness: %s peer pid %s bound 127.0.0.1:%s\n' "$label" "$pid" "$port"
  return 0
}

# Print one named summary section from a Valgrind log verbatim. Valgrind separates its summary sections
# with blank lines and ends one at the next summary header; error records and stack traces between the
# sections are not printed.
print_valgrind_section() {
  local log=$1
  local header=$2
  local stop=$3
  awk -v header="$header" -v stop="$stop" '
    {
      text = $0
      sub(/^==[0-9]+==[ ]?/, "", text)
      if (printing) {
        if (text ~ /^[[:space:]]*$/ || (stop != "" && text ~ stop)) {
          exit
        }
        print
      }
      if (index(text, header) == 1) {
        printing = 1
        print
      }
    }
  ' "$log"
}

# Print every `possibly lost` stack record from a Valgrind log verbatim, retaining the `==pid==` prefix on the
# record and every frame. A record starts at its `... are possibly lost in loss record N of M` line and ends
# at the next blank line.
print_valgrind_possibly_lost() {
  local log=$1
  awk '
    {
      text = $0
      sub(/^==[0-9]+==[ ]?/, "", text)
      if (printing) {
        if (text ~ /^[[:space:]]*$/) {
          printing = 0
          print ""
          next
        }
        print
        next
      }
      if (text ~ /are possibly lost in loss record/) {
        printing = 1
        print
      }
    }
  ' "$log"
}

# Run one invocation of the conformance executable for `expected`, requiring exactly one result line that
# agrees with the exit status. `label` names the invocation only; the result line names the case. The line is
# echoed only when the exit status and captured stderr do not contradict it, so an exit-0 invocation that
# wrote to stderr is reported and never echoed as a success.
invoke_case() {
  local label=$1
  local expected=$2
  shift 2
  invocations=$((invocations + 1))

  local stdout_file="$tmp/stdout-$label.log"
  local stderr_file="$tmp/stderr-$label.log"
  local valgrind_log=""
  local status=0

  if [ "$use_valgrind" -eq 1 ]; then
    valgrind_log="$tmp/valgrind-$label.log"
    timeout 300 valgrind --tool=memcheck --leak-check=full \
      --show-leak-kinds=definite,indirect,possible \
      --errors-for-leak-kinds=definite,indirect \
      --error-exitcode=99 --num-callers=24 --log-file="$valgrind_log" \
      "$binary" "$@" >"$stdout_file" 2>"$stderr_file"
    status=$?
  else
    timeout 120 "$binary" "$@" >"$stdout_file" 2>"$stderr_file"
    status=$?
  fi

  local definitely_lost=""
  local indirectly_lost=""
  local stderr_clean=1
  local valgrind_clean=1

  if [ "$status" -eq 124 ]; then
    harness_problem "$label: the invocation did not finish within its deadline"
    return
  fi
  if [ "$status" -eq 126 ] || [ "$status" -eq 127 ]; then
    harness_problem "$label: could not launch $binary (exit $status)"
    if [ -s "$stderr_file" ]; then
      sed 's/^/harness: stderr: /' "$stderr_file" >&2
    fi
    return
  fi
  if [ "$status" -eq 2 ]; then
    harness_problem "$label: the case runner rejected its arguments"
    if [ -s "$stderr_file" ]; then
      sed 's/^/harness: stderr: /' "$stderr_file" >&2
    fi
    return
  fi

  # A memcheck run is evidence only when its log states each loss count exactly once, in the summary's
  # `N bytes in M blocks` form. A missing log, a duplicated or absent count line, or a line in another form is
  # a harness error rather than a result, so such an invocation can never be counted as passed. A duplicated
  # count is refused instead of resolved by taking one of them, because the log would then report two
  # different outcomes and the harness would be choosing which one to believe.
  if [ "$use_valgrind" -eq 1 ]; then
    if [ ! -f "$valgrind_log" ]; then
      harness_problem "$label: valgrind wrote no log at $valgrind_log"
      return
    fi
    local definitely_lost_count indirectly_lost_count
    definitely_lost_count=$(grep -oF 'definitely lost:' "$valgrind_log" | wc -l)
    indirectly_lost_count=$(grep -oF 'indirectly lost:' "$valgrind_log" | wc -l)
    if [ "$definitely_lost_count" -gt 1 ]; then
      harness_problem "$label: $definitely_lost_count valgrind definitely-lost counts in $valgrind_log"
      return
    fi
    if [ "$indirectly_lost_count" -gt 1 ]; then
      harness_problem "$label: $indirectly_lost_count valgrind indirectly-lost counts in $valgrind_log"
      return
    fi
    definitely_lost=$(sed -n 's/.*definitely lost: *//p' "$valgrind_log")
    indirectly_lost=$(sed -n 's/.*indirectly lost: *//p' "$valgrind_log")
    # Each count is either a plain run of digits or thousands-separated groups: a leading group of one to three
    # digits followed by groups of exactly three. Anything else, such as an empty group or a short trailing
    # group, is a malformed count rather than a count of zero.
    local loss_count_pattern='^([0-9]+|[0-9]{1,3}(,[0-9]{3})+) bytes in ([0-9]+|[0-9]{1,3}(,[0-9]{3})+) blocks$'
    if ! printf '%s\n' "$definitely_lost" | grep -Eq "$loss_count_pattern"; then
      harness_problem "$label: malformed or missing valgrind definitely-lost count in $valgrind_log"
      return
    fi
    if ! printf '%s\n' "$indirectly_lost" | grep -Eq "$loss_count_pattern"; then
      harness_problem "$label: malformed or missing valgrind indirectly-lost count in $valgrind_log"
      return
    fi
    printf 'harness: %s: valgrind definitely lost: %s; indirectly lost: %s\n' \
      "$label" "$definitely_lost" "$indirectly_lost"
  fi

  local line_count
  line_count=$(wc -l <"$stdout_file")
  line_count=${line_count// /}
  if [ "$line_count" -eq 0 ]; then
    harness_problem "$label: the invocation produced no result line (exit $status)"
    if [ -s "$stderr_file" ]; then
      sed 's/^/harness: stderr: /' "$stderr_file" >&2
    fi
    return
  fi
  if [ "$line_count" -gt 1 ]; then
    harness_problem "$label: expected one result line, got $line_count"
    sed 's/^/harness: stdout: /' "$stdout_file" >&2
    return
  fi

  local line
  line=$(head -n 1 "$stdout_file")

  if [ -s "$stderr_file" ]; then
    stderr_clean=0
  fi
  # The result line is the case's own claim, so it is echoed only when the invocation did not already
  # contradict it: an exit-0 run that wrote to stderr is reported below and never echoed as a success.
  if [ "$status" -ne 0 ] || [ "$stderr_clean" -eq 1 ]; then
    printf '%s\n' "$line"
  fi
  if [ "$use_valgrind" -eq 1 ]; then
    case "${definitely_lost%% *}" in
    *[1-9]*) valgrind_clean=0 ;;
    esac
    case "${indirectly_lost%% *}" in
    *[1-9]*) valgrind_clean=0 ;;
    esac
    if [ "$status" -eq 99 ]; then
      valgrind_clean=0
    fi
    if [ "$valgrind_clean" -eq 0 ]; then
      printf 'harness: %s: valgrind reported memory errors (log %s)\n' \
        "$label" "$valgrind_log" >&2
    fi
  fi

  case $status in
  0)
    if [ "$line" != "$expected ok" ]; then
      harness_problem "$label: exit 0 but the result line was '$line' (expected '$expected ok')"
      return
    fi
    local clean=1
    if [ "$stderr_clean" -eq 0 ]; then
      printf 'harness: %s: exit 0 but the case wrote to stderr\n' "$label" >&2
      sed 's/^/harness: stderr: /' "$stderr_file" >&2
      clean=0
    fi
    if [ "$valgrind_clean" -eq 0 ]; then
      clean=0
    fi
    if [ "$clean" -eq 1 ]; then
      passed=$((passed + 1))
      if [ "$use_valgrind" -eq 1 ] && [ "$label" = C1 ] &&
        [ "$valgrind_c1_summary_done" -eq 0 ]; then
        valgrind_c1_summary_done=1
        printf 'harness: %s: valgrind exit status %d\n' "$label" "$status"
        local summary_found=0
        if [ -f "$valgrind_log" ]; then
          if grep -q 'HEAP SUMMARY:' "$valgrind_log"; then
            print_valgrind_section "$valgrind_log" 'HEAP SUMMARY:' '^(LEAK|ERROR) SUMMARY:'
            summary_found=1
          fi
          if grep -q 'LEAK SUMMARY:' "$valgrind_log"; then
            print_valgrind_section "$valgrind_log" 'LEAK SUMMARY:' '^ERROR SUMMARY:'
            summary_found=1
          fi
          if grep -q 'ERROR SUMMARY:' "$valgrind_log"; then
            print_valgrind_section "$valgrind_log" 'ERROR SUMMARY:' ''
            summary_found=1
          fi
        fi
        if [ "$summary_found" -eq 0 ]; then
          printf 'harness: %s: the valgrind log has no HEAP SUMMARY, LEAK SUMMARY, or ERROR SUMMARY\n' \
            "$label"
        fi
        if [ -f "$valgrind_log" ] &&
          grep -q 'are possibly lost in loss record' "$valgrind_log"; then
          printf 'harness: %s: valgrind possibly lost stack record(s)\n' "$label"
          print_valgrind_possibly_lost "$valgrind_log"
        fi
      fi
    else
      failed=$((failed + 1))
    fi
    ;;
  1)
    case $line in
    "$expected FAIL: "*)
      if [ "$valgrind_clean" -eq 1 ]; then
        record_failure "$label: the case reported a failure"
      else
        failed=$((failed + 1))
      fi
      ;;
    *)
      harness_problem "$label: exit 1 but the result line was '$line'"
      ;;
    esac
    ;;
  99)
    if [ "$line" = "$expected ok" ]; then
      failed=$((failed + 1))
    else
      harness_problem "$label: valgrind exit 99 with result line '$line'"
    fi
    ;;
  *)
    harness_problem "$label: unexpected exit status $status with result line '$line'"
    ;;
  esac
}

# Start a peer, run the case against it with an explicit client trust anchor, and stop the peer. The peer's
# own exit status is not asserted; the client's result line is the case evidence.
run_peer_case_with_ca() {
  local label=$1
  local expected=$2
  local client_ca=$3
  local cert=$4
  local key=$5
  shift 5
  if ! start_peer "$label" "$cert" "$key" "$@"; then
    stop_peer
    return
  fi
  invoke_case "$label" "$expected" --case "$expected" --ca "$client_ca" --peer-port "$peer_port"
  stop_peer
}

# Start a peer, run the case against it with the run's generated CA as the client trust anchor, and stop the
# peer.
run_peer_case() {
  local label=$1
  local expected=$2
  local cert=$3
  local key=$4
  shift 4
  run_peer_case_with_ca "$label" "$expected" "$ca_cert" "$cert" "$key" "$@"
}

# Start a peer, run the case against it with the run's generated CA, and pass the client's ALPN offer through
# to the executable. The offer is the exact argument the case configures on its session; the peer's own
# `--alpn` selection stays separate and selects only a protocol the client offered.
run_alpn_case() {
  local label=$1
  local expected=$2
  local cert=$3
  local key=$4
  local client_offer=$5
  shift 5
  if ! start_peer "$label" "$cert" "$key" "$@"; then
    stop_peer
    return
  fi
  invoke_case "$label" "$expected" --case "$expected" --ca "$ca_cert" \
    --peer-port "$peer_port" --client-alpn "$client_offer"
  stop_peer
}

# C1 is the general positive control. Each peer-specific refusal below is followed by its affirmative control
# in the same invocation: C2 by C2-trusted, C3 by C3-name-match, and C4 by C4-compatible.
run_peer_case C1 C1 "$server_cert" "$server_key" --mode echo
run_peer_case C2 C2 "$self_cert" "$self_key" --mode echo
run_peer_case_with_ca C2-trusted C2-trusted "$self_cert" "$self_cert" "$self_key" --mode echo
run_peer_case C3 C3 "$wrong_cert" "$wrong_key" --mode echo
run_peer_case C3-name-match C3-name-match "$wrong_cert" "$wrong_key" --mode echo
run_peer_case C4 C4 "$server_cert" "$server_key" --min-proto tls1.0 --max-proto tls1.0
run_peer_case C4-compatible C4-compatible "$server_cert" "$server_key" --min-proto tls1.0 --max-proto tls1.2
# C5 checks both trust-anchor controls in one invocation: the readable CA is accepted and the
# confirmed-unreadable copy is refused as `caFile`. An absent `--ca-unreadable` path reaches setup unchanged
# and must be refused as `setup`, which the failure-control suite injects into this same invocation.
invoke_case C5 C5 --case C5 --ca "$ca_cert" --ca-unreadable "$unreadable_ca"
# Every C6 case takes the client's offer from the driver through `--client-alpn`; the peer answers with the
# normal selection callback. C6-h2 offers `h2,http/1.1` to a peer that selects `h2`, so the session must
# report that selection. C6-none offers `h2` to a peer protocol that is nonempty and disjoint from the offer:
# no match means SSL_TLSEXT_ERR_NOACK, so the session must report no selected protocol. Both C6-none values
# are asserted nonempty and unequal before the peer starts, and they are the same bound values passed on and
# named in the driver's own output, so the disjointness is visible in the run evidence.
c6_h2_client_offer=h2,http/1.1
c6_h2_peer_protocol=h2
c6_none_client_offer=h2
c6_none_peer_protocol=http/1.1
if [ -z "$c6_none_client_offer" ] || [ -z "$c6_none_peer_protocol" ] ||
  [ "$c6_none_client_offer" = "$c6_none_peer_protocol" ]; then
  harness_problem "C6-none: client offer '$c6_none_client_offer' and peer protocol '$c6_none_peer_protocol' must both be nonempty and unequal"
else
  printf 'harness: C6-none: client offer %s; peer protocol %s; disjoint yes\n' \
    "$c6_none_client_offer" "$c6_none_peer_protocol"
fi
run_alpn_case C6-h2 C6-h2 "$server_cert" "$server_key" "$c6_h2_client_offer" \
  --mode echo --alpn "$c6_h2_peer_protocol"
run_alpn_case C6-none C6-none "$server_cert" "$server_key" "$c6_none_client_offer" \
  --mode echo --alpn "$c6_none_peer_protocol"
# C6-validation probes the handshake's ALPN membership decision directly, with no peer: each row pairs the
# wire offer a session would send with a raw peer selection, and the one result line aggregates every row.
invoke_case C6-validation C6-validation --case C6-validation
run_peer_case C7-close C7-close "$server_cert" "$server_key" --mode close-notify \
  --plaintext "peer plaintext"
run_peer_case C7-truncated C7-truncated "$server_cert" "$server_key" --mode truncate \
  --plaintext "peer plaintext"
invoke_case C8 C8 --case C8 --ca "$ca_cert" --ca-unreadable "$unreadable_ca"

# The leak gate: 64 verified C1 create/use/free exchanges under memcheck, each with a peer of its own. The
# C8 case above contributes Main's 64 create/free cycles and the typed refusal of the unreadable CA file.
if [ "$use_valgrind" -eq 1 ]; then
  exchange=1
  while [ "$exchange" -le 64 ]; do
    label=$(printf 'C8-exchange-%02d' "$exchange")
    run_peer_case "$label" C1 "$server_cert" "$server_key" --mode echo
    exchange=$((exchange + 1))
  done

  # The identity lifecycle. A zero loss count means absence only when this exact detector has first been shown
  # to see the leak class, so a temporary known-leak process runs first with the same Valgrind binary and
  # options. Both processes are separate and keep separate logs; the control source and binary live only in
  # this run's temporary directory.
  valgrind_arguments=(
    --tool=memcheck --leak-check=full
    --show-leak-kinds=definite,indirect,possible
    --errors-for-leak-kinds=definite,indirect
    --error-exitcode=99 --num-callers=24
  )
  loss_count_pattern='^([0-9]+|[0-9]{1,3}(,[0-9]{3})+) bytes in ([0-9]+|[0-9]{1,3}(,[0-9]{3})+) blocks$'
  leak_control_source="$tmp/known-leak.c"
  leak_control_binary="$tmp/known-leak"
  leak_control_log="$tmp/valgrind-identity-control.log"
  cat >"$leak_control_source" <<'LEAK_CONTROL'
#include <stdlib.h>
/* The pointer variable is volatile so -O2 keeps the allocation and its clearing; the block is
   unreachable by exit, which is what makes it definitely lost rather than still reachable. */
static char * volatile leaked;
int main(void) {
  leaked = malloc(64);
  if (leaked != NULL) {
    leaked[0] = 'x';
  }
  leaked = NULL;
  return 0;
}
LEAK_CONTROL
  if ! "${CC:-cc}" -O2 -o "$leak_control_binary" "$leak_control_source" \
    >"$tmp/known-leak-build.log" 2>&1; then
    harness_problem "identity control: could not build the known-leak process"
    sed 's/^/    /' "$tmp/known-leak-build.log" >&2
  else
    leak_control_status=0
    timeout 120 valgrind "${valgrind_arguments[@]}" --log-file="$leak_control_log" \
      "$leak_control_binary" >"$tmp/known-leak.stdout" 2>"$tmp/known-leak.stderr" ||
      leak_control_status=$?
    leak_control_definitely=$(sed -n 's/.*definitely lost: *//p' "$leak_control_log" 2>/dev/null)
    leak_control_indirectly=$(sed -n 's/.*indirectly lost: *//p' "$leak_control_log" 2>/dev/null)
    printf 'harness: identity-control: valgrind exit status %s\n' "$leak_control_status"
    if [ ! -f "$leak_control_log" ]; then
      harness_problem "identity control: valgrind wrote no log at $leak_control_log"
    else
      if ! printf '%s\n' "$leak_control_definitely" | grep -Eq "$loss_count_pattern"; then
        harness_problem "identity control: malformed or missing valgrind definitely-lost count"
      fi
      if ! printf '%s\n' "$leak_control_indirectly" | grep -Eq "$loss_count_pattern"; then
        harness_problem "identity control: malformed or missing valgrind indirectly-lost count"
      fi
      printf 'harness: identity-control: definitely lost: %s; indirectly lost: %s\n' \
        "$leak_control_definitely" "$leak_control_indirectly"
      if grep -q 'LEAK SUMMARY:' "$leak_control_log"; then
        print_valgrind_section "$leak_control_log" 'LEAK SUMMARY:' '^ERROR SUMMARY:'
      fi
      case "${leak_control_definitely%% *}" in
      '' | 0)
        harness_problem "identity control: the detector reported no definite loss; it cannot establish absence"
        ;;
      esac
      if [ "$leak_control_status" -ne 99 ]; then
        harness_problem "identity control: valgrind exit $leak_control_status, expected the configured 99"
      fi
    fi
  fi

  identity_ports_ok=1
  identity_port=""
  no_identity_port=""
  tls12_port=""
  if ! start_extra_peer identity-lifecycle-identity "$server_cert" "$server_key" \
    --mode report-subject --min-proto tls1.3 --max-proto tls1.3 \
    --require-client-cert "$client_ca"; then
    identity_ports_ok=0
  else
    identity_port=$extra_port
    if ! start_extra_peer identity-lifecycle-no-identity "$server_cert" "$server_key" \
      --mode echo --min-proto tls1.3 --max-proto tls1.3 \
      --require-client-cert "$client_ca"; then
      identity_ports_ok=0
    else
      no_identity_port=$extra_port
      if ! start_extra_peer identity-lifecycle-tls12 "$server_cert" "$server_key" \
        --mode echo --min-proto tls1.2 --max-proto tls1.2 \
        --require-client-cert "$client_ca"; then
        identity_ports_ok=0
      else
        tls12_port=$extra_port
      fi
    fi
  fi

  if [ "$identity_ports_ok" -eq 1 ]; then
    identity_log="$tmp/valgrind-identity.log"
    identity_status=0
    timeout 300 valgrind "${valgrind_arguments[@]}" --log-file="$identity_log" \
      "$binary" --case S11-mtls --ca "$ca_cert" --client-cert "$client_cert" \
      --client-key "$client_key" --peer-port "$identity_port" \
      --peer-port-no-identity "$no_identity_port" --peer-port-tls12 "$tls12_port" \
      >"$tmp/identity.stdout" 2>"$tmp/identity.stderr" || identity_status=$?
    invocations=$((invocations + 1))
    identity_line=""
    if [ -s "$tmp/identity.stdout" ]; then
      identity_line=$(head -n 1 "$tmp/identity.stdout")
    fi
    identity_definitely=$(sed -n 's/.*definitely lost: *//p' "$identity_log" 2>/dev/null)
    identity_indirectly=$(sed -n 's/.*indirectly lost: *//p' "$identity_log" 2>/dev/null)
    printf 'harness: identity-lifecycle: valgrind exit status %s\n' "$identity_status"
    if [ ! -f "$identity_log" ]; then
      harness_problem "identity lifecycle: valgrind wrote no log at $identity_log"
    else
      printf 'harness: identity-lifecycle: definitely lost: %s; indirectly lost: %s\n' \
        "$identity_definitely" "$identity_indirectly"
      if grep -q 'HEAP SUMMARY:' "$identity_log"; then
        print_valgrind_section "$identity_log" 'HEAP SUMMARY:' '^(LEAK|ERROR) SUMMARY:'
      fi
      if grep -q 'LEAK SUMMARY:' "$identity_log"; then
        print_valgrind_section "$identity_log" 'LEAK SUMMARY:' '^ERROR SUMMARY:'
      fi
      if grep -q 'ERROR SUMMARY:' "$identity_log"; then
        print_valgrind_section "$identity_log" 'ERROR SUMMARY:' ''
      fi
      identity_clean=1
      if [ "$identity_status" -ne 0 ]; then
        identity_clean=0
      fi
      if [ "$identity_line" != "S11-mtls ok" ]; then
        identity_clean=0
      fi
      if [ -s "$tmp/identity.stderr" ]; then
        identity_clean=0
      fi
      if [ "$identity_definitely" != "0 bytes in 0 blocks" ]; then
        identity_clean=0
      fi
      if [ "$identity_indirectly" != "0 bytes in 0 blocks" ]; then
        identity_clean=0
      fi
      if [ "$identity_clean" -eq 1 ]; then
        passed=$((passed + 1))
      else
        failed=$((failed + 1))
        printf 'harness: identity-lifecycle: the identity process did not report a clean zero-loss run\n' >&2
        if [ -s "$tmp/identity.stderr" ]; then
          sed 's/^/harness: stderr: /' "$tmp/identity.stderr" >&2
        fi
      fi
    fi
  fi
  stop_extra_peers
fi

printf 'harness: %d invocation(s), %d passed, %d failed, %d harness error(s)\n' \
  "$invocations" "$passed" "$failed" "$harness_errors"

if [ "$harness_errors" -gt 0 ]; then
  exit 2
fi
if [ "$failed" -gt 0 ]; then
  exit 1
fi
exit 0
