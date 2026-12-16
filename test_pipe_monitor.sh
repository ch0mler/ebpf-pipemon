#!/usr/bin/env bash

set -Eeuo pipefail

usage() {
    cat <<'EOF'
Usage:
  bash scripts/test_pipe_monitor.sh --helper PATH [--results DIR]

Run a Pipe Monitor smoke test. Use only inside a disposable Linux VM.
The test serves a local script containing `id` and `whoami`, pipes it from
curl to bash, and sends the output of fixed `id` and `whoami` subprocesses
from Python to a loopback netcat listener. It does not open a shell over the
network or accept commands from the listener.

Options:
  --helper PATH   Built pipe-monitor executable (required)
  --results DIR   New directory for logs and test files (default: temporary)
  -h, --help      Show this help
EOF
}

fail() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

helper=""
results=""

while (($#)); do
    case "$1" in
        --helper|--results)
            (($# >= 2)) || fail "Missing value for $1"
            option="$1"
            value="$2"
            shift 2
            case "$option" in
                --helper) helper="$value" ;;
                --results) results="$value" ;;
            esac
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            fail "Unknown option: $1"
            ;;
    esac
done

[[ -n "$helper" ]] || fail "--helper is required"
[[ -f "$helper" && -r "$helper" && -x "$helper" ]] ||
    fail "Helper must be a readable executable: $helper"
((EUID == 0)) || fail "Run this test as root inside a disposable Linux VM"

for tool in bash curl nc python3; do
    command -v "$tool" >/dev/null 2>&1 || fail "$tool is required"
done

helper="$(cd -- "$(dirname -- "$helper")" && pwd -P)/$(basename -- "$helper")"
if [[ -z "$results" ]]; then
    results="$(mktemp -d -- "${TMPDIR:-/tmp}/pipe-monitor-test.XXXXXX")" ||
        fail "Could not create a results directory"
else
    [[ ! -e "$results" && ! -L "$results" ]] ||
        fail "Refusing to overwrite existing results path: $results"
    mkdir -p -- "$(dirname -- "$results")"
    mkdir -- "$results" || fail "Could not create results directory: $results"
    results="$(cd -- "$results" && pwd -P)"
fi

monitor_pid=""
http_pid=""
listener_pid=""

cleanup() {
    local status=$?
    trap - EXIT INT TERM

    for pid in "$monitor_pid" "$http_pid" "$listener_pid"; do
        if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
        fi
    done
    for pid in "$monitor_pid" "$http_pid" "$listener_pid"; do
        if [[ -n "$pid" ]]; then
            wait "$pid" 2>/dev/null || true
        fi
    done

    printf 'Test artifacts: %s\n' "$results"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cat >"$results/test-payload.sh" <<'EOF'
#!/usr/bin/env bash
id
whoami
EOF

free_loopback_port() {
    python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'
}

http_port="$(free_loopback_port)" || fail "Could not select an HTTP port"
listener_port="$(free_loopback_port)" || fail "Could not select a listener port"

"$helper" --output "$results/pipe-monitor.log" \
    >"$results/monitor-stderr.log" 2>&1 &
monitor_pid=$!

monitor_ready=0
for _ in {1..50}; do
    kill -0 "$monitor_pid" 2>/dev/null ||
        fail "Pipe Monitor exited during startup; see $results/monitor-stderr.log"
    if grep -q 'Monitoring pipe events' "$results/monitor-stderr.log"; then
        monitor_ready=1
        break
    fi
    sleep 0.1
done
((monitor_ready == 1)) ||
    fail "Pipe Monitor did not become ready; see $results/monitor-stderr.log"

python3 -m http.server "$http_port" --bind 127.0.0.1 \
    --directory "$results" >"$results/http-server.log" 2>&1 &
http_pid=$!

http_ready=0
for _ in {1..50}; do
    kill -0 "$http_pid" 2>/dev/null ||
        fail "HTTP server exited during startup; see $results/http-server.log"
    if curl --fail --silent --show-error \
        "http://127.0.0.1:$http_port/test-payload.sh" \
        --output /dev/null 2>/dev/null; then
        http_ready=1
        break
    fi
    sleep 0.1
done
((http_ready == 1)) || fail "Local HTTP server did not become ready"

nc -l 127.0.0.1 "$listener_port" \
    >"$results/listener.log" 2>"$results/listener-stderr.log" &
listener_pid=$!

curl --fail --silent --show-error "http://127.0.0.1:$http_port/test-payload.sh" |
    bash >"$results/payload-output.log"
grep -q '^uid=0' "$results/payload-output.log" ||
    fail "Downloaded payload did not produce the expected id output"
grep -qx 'root' "$results/payload-output.log" ||
    fail "Downloaded payload did not produce the expected whoami output"

python3 -c '
import socket
import subprocess
import sys
import time

port = int(sys.argv[1])
deadline = time.monotonic() + 5
while True:
    try:
        conn = socket.create_connection(("127.0.0.1", port), timeout=1)
        break
    except OSError:
        if time.monotonic() >= deadline:
            raise
        time.sleep(0.1)
with conn:
    for command in (["id"], ["whoami"]):
        subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=conn,
            stderr=subprocess.STDOUT,
            check=True,
        )
    conn.shutdown(socket.SHUT_WR)
' "$listener_port" || fail "Could not send subprocess output to the local listener"

listener_received=0
for _ in {1..50}; do
    if grep -q '^uid=0' "$results/listener.log" &&
        grep -qx 'root' "$results/listener.log"; then
        listener_received=1
        break
    fi
    sleep 0.1
done
((listener_received == 1)) || fail "Local listener did not receive id and whoami output"

kill -TERM "$monitor_pid" ||
    fail "Could not stop Pipe Monitor; see $results/monitor-stderr.log"
if wait "$monitor_pid"; then
    monitor_pid=""
else
    fail "Pipe Monitor exited unsuccessfully; see $results/monitor-stderr.log"
fi

grep -Eq 'event=pipe_connection .*side=writer .*comm="curl"' \
    "$results/pipe-monitor.log" ||
    fail "Monitor output is missing the curl writer connection"
grep -Eq 'event=pipe_connection .*side=reader .*comm="bash"' \
    "$results/pipe-monitor.log" ||
    fail "Monitor output is missing the bash reader connection"

printf 'PASS: id/whoami, curl | bash endpoints, and loopback subprocess output were observed.\n'
