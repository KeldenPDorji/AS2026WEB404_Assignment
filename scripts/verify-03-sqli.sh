#!/usr/bin/env bash
# Practical 3 - SQL Injection: auth bypass + UNION dump work when vulnerable, blocked when secure.
source "$(dirname "$0")/lib.sh"
APP=03-SQL-Injection/app.js
BYPASS="' OR '1'='1' -- "
UNION="' UNION SELECT id, username, password, role FROM users-- "
echo "=== Practical 3: SQL Injection ==="
echo

# ---- VULNERABLE ------------------------------------------------------------
start_mode vulnerable "$APP"
curl -s -o outputs/sqli-v-login.html -X POST "http://localhost:$PORT/login" --data-urlencode "username=$BYPASS" --data-urlencode 'password=x'
curl -s -o outputs/sqli-v-union.html -G "http://localhost:$PORT/search" --data-urlencode "q=$UNION"
vlogin=$(grep -o 'Logged in as [a-z]* (role: [a-z]*)' outputs/sqli-v-login.html | head -1)
vpw=$(grep -oE 'S3cr3t!|hunter2|p@ssw0rd' outputs/sqli-v-union.html | sort -u | tr '\n' ' ')
echo "[VULNERABLE] login  \"' OR '1'='1' --\"  -> $vlogin   => auth bypass"
echo "[VULNERABLE] search \"' UNION SELECT..users--\" -> leaked passwords: $vpw"
stop_mode
echo

# ---- SECURE ----------------------------------------------------------------
start_mode secure "$APP"
curl -s -o outputs/sqli-s-login.html -X POST "http://localhost:$PORT/login" --data-urlencode "username=$BYPASS" --data-urlencode 'password=x'
curl -s -o outputs/sqli-s-union.html -G "http://localhost:$PORT/search" --data-urlencode "q=$UNION"
grep -q 'Invalid credentials' outputs/sqli-s-login.html && s1='Invalid credentials' || s1='?'
grep -q 'No results' outputs/sqli-s-union.html && s2='No results (payload treated as literal text)' || s2='?'
echo "[SECURE] login  same payload -> $s1   => bypass BLOCKED"
echo "[SECURE] search same payload -> $s2   => dump BLOCKED"
stop_mode
echo

[ -n "$vlogin" ] && [ -n "$vpw" ] && [ "$s1" = "Invalid credentials" ] \
  && echo "RESULT: injection works when vulnerable, neutralised when secure  [PASS]" \
  || echo "RESULT: unexpected outcome  [FAIL]"
