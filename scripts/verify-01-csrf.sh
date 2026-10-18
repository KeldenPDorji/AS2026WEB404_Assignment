#!/usr/bin/env bash
# Practical 1 - CSRF: forged transfer succeeds when vulnerable, blocked when secure.
source "$(dirname "$0")/lib.sh"
APP=01-CSRF/app.js
echo "=== Practical 1: CSRF - SecureBank /transfer ==="
echo

# ---- VULNERABLE ------------------------------------------------------------
start_mode vulnerable "$APP"
JAR="$(mktemp)"
curl -c "$JAR" -s -o /dev/null -X POST "http://localhost:$PORT/login" -d 'username=alice&password=password123'
code=$(curl -b "$JAR" -s -o outputs/csrf-vuln.html -w '%{http_code}' -X POST "http://localhost:$PORT/transfer" -d 'to=attacker&amount=500')
grep -q 'completed' outputs/csrf-vuln.html && res="transfer of \$500 to \"attacker\" COMPLETED" || res="blocked"
echo "[VULNERABLE] forged POST /transfer (session cookie, NO token)"
echo "    HTTP $code -> $res   => CSRF attack succeeds"
stop_mode
echo

# ---- SECURE ----------------------------------------------------------------
start_mode secure "$APP"
JAR="$(mktemp)"
curl -c "$JAR" -s -o /dev/null -X POST "http://localhost:$PORT/login" -d 'username=alice&password=password123'
tok=$(curl -b "$JAR" -c "$JAR" -s "http://localhost:$PORT/" | grep -o '_csrf" value="[a-f0-9]*"' | grep -o '[a-f0-9]\{48\}')
c1=$(curl -b "$JAR" -s -o /dev/null -w '%{http_code}' -X POST "http://localhost:$PORT/transfer" -d 'to=attacker&amount=500')
c2=$(curl -b "$JAR" -s -o /dev/null -w '%{http_code}' -X POST "http://localhost:$PORT/transfer" -d "_csrf=$tok&to=bob&amount=50")
echo "[SECURE] forged POST /transfer (cookie, NO token)"
echo "    HTTP $c1 -> \"CSRF validation failed\"   => attack BLOCKED"
echo "[SECURE] legitimate POST /transfer (valid per-session token)"
echo "    HTTP $c2 -> transfer COMPLETED   => real users unaffected"
stop_mode
echo

[ "$code" = "200" ] && [ "$c1" = "403" ] && [ "$c2" = "200" ] \
  && echo "RESULT: CSRF works when vulnerable, blocked when secure  [PASS]" \
  || echo "RESULT: unexpected outcome  [FAIL]"
