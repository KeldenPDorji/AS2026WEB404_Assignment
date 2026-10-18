#!/usr/bin/env bash
# Practical 5 - JWT: tampering + alg:none forge admin when vulnerable, rejected when secure.
source "$(dirname "$0")/lib.sh"
APP=05-JWT/app.js
login()  { curl -s -X POST "http://localhost:$PORT/login" -d "username=$1&password=$2" | jq -r .token; }
admin()  { curl -s -o /dev/null -w '%{http_code}' "http://localhost:$PORT/admin" -H "Authorization: Bearer $1"; }
adminr() { curl -s "http://localhost:$PORT/admin" -H "Authorization: Bearer $1" | jq -r '.error // .secret'; }
echo "=== Practical 5: JWT ==="
echo

# ---- VULNERABLE ------------------------------------------------------------
start_mode vulnerable "$APP"
TOKEN=$(login bob hunter2)
TAMP=$(node 05-JWT/attack.js tamper "$TOKEN")
NONE=$(node 05-JWT/attack.js none)
echo "login bob (role user) -> token issued"
echo "[VULNERABLE] bob /admin           -> HTTP $(admin "$TOKEN")  ($(adminr "$TOKEN"))"
echo "[VULNERABLE] tampered role=admin  -> HTTP $(admin "$TAMP")  => $(adminr "$TAMP")"
echo "[VULNERABLE] alg:none forged admin-> HTTP $(admin "$NONE")  => $(adminr "$NONE")"
stop_mode
echo

# ---- SECURE ----------------------------------------------------------------
start_mode secure "$APP"
TOKEN=$(login bob hunter2)
TAMP=$(node 05-JWT/attack.js tamper "$TOKEN")
NONE=$(node 05-JWT/attack.js none)
ALICE=$(login alice 'S3cr3t!')
st=$(admin "$TAMP"); sn=$(admin "$NONE"); sa=$(admin "$ALICE")
echo "[SECURE] tampered role=admin   -> HTTP $st  => $(adminr "$TAMP")"
echo "[SECURE] alg:none forged admin -> HTTP $sn  => $(adminr "$NONE")"
echo "[SECURE] legit alice (admin)   -> HTTP $sa  => real admin still works"
stop_mode
echo

[ "$st" = "401" ] && [ "$sn" = "401" ] && [ "$sa" = "200" ] \
  && echo "RESULT: JWT forgery works when vulnerable, blocked when secure  [PASS]" \
  || echo "RESULT: unexpected outcome  [FAIL]"
