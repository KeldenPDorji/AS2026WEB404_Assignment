#!/usr/bin/env bash
# Practical 4 - Command Injection: `;id` runs when vulnerable, rejected when secure.
source "$(dirname "$0")/lib.sh"
APP=04-Command-Injection/app.js
PAYLOAD='host=127.0.0.1%3Bid'      # 127.0.0.1;id  (%3B = ';')
echo "=== Practical 4: Command Injection ==="
echo

# ---- VULNERABLE ------------------------------------------------------------
start_mode vulnerable "$APP"
curl -s "http://localhost:$PORT/api/ping?$PAYLOAD" -o outputs/cmdi-vuln.json
vid=$(jq -r '.output' outputs/cmdi-vuln.json | grep -o 'uid=[0-9]*([a-z]*)[^ ]*' | head -1)
echo "[VULNERABLE] GET /api/ping?host=127.0.0.1;id"
echo "    ping ran, then injected 'id' ran -> $vid   => remote command execution"
stop_mode
echo

# ---- SECURE ----------------------------------------------------------------
start_mode secure "$APP"
curl -s "http://localhost:$PORT/api/ping?$PAYLOAD" -o outputs/cmdi-sec-inject.json
curl -s "http://localhost:$PORT/api/ping?host=127.0.0.1" -o outputs/cmdi-sec-valid.json
sok=$(jq -r '.ok' outputs/cmdi-sec-inject.json)
sreason=$(jq -r '.output' outputs/cmdi-sec-inject.json | head -1)
vok=$(jq -r '.ok' outputs/cmdi-sec-valid.json)
echo "[SECURE] GET /api/ping?host=127.0.0.1;id"
echo "    ok=$sok -> $sreason   => 'id' never runs, attack BLOCKED"
echo "[SECURE] GET /api/ping?host=127.0.0.1 (valid)"
echo "    ok=$vok -> ping succeeds   => legitimate use still works"
stop_mode
echo

[ -n "$vid" ] && [ "$sok" = "false" ] && [ "$vok" = "true" ] \
  && echo "RESULT: command injection works when vulnerable, blocked when secure  [PASS]" \
  || echo "RESULT: unexpected outcome  [FAIL]"
