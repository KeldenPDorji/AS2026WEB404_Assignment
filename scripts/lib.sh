# Shared helpers for the verify scripts.
# Each verify script starts the relevant app in a given MODE, waits (deterministically)
# until it answers HTTP, runs the attack with curl, then stops it.
PORT=3000
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1
mkdir -p outputs
SRVLOG=outputs/_server.log

kill_port() { local p; p="$(lsof -ti tcp:$PORT 2>/dev/null)"; [ -n "$p" ] && kill $p 2>/dev/null; return 0; }

# start_mode <vulnerable|secure> <app.js path>
start_mode() {
  kill_port
  MODE="$1" node "$2" >"$SRVLOG" 2>&1 &
  SRV=$!
  # Deterministic readiness wait: poll until the server answers, fail fast if it dies.
  until curl -s -o /dev/null --max-time 1 "http://localhost:$PORT/" 2>/dev/null; do
    kill -0 "$SRV" 2>/dev/null || { echo "server failed to start:"; tail -n 5 "$SRVLOG"; exit 1; }
  done
}

stop_mode() { kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null; return 0; }

trap 'stop_mode; kill_port' EXIT
