#!/usr/bin/env bash
# Practical 2 - File Upload: malicious files accepted when vulnerable, blocked when secure.
source "$(dirname "$0")/lib.sh"
APP=02-File-Upload/app.js
S=02-File-Upload/samples
clean() { find 02-File-Upload/uploads -type f ! -name .gitkeep -delete 2>/dev/null; }
echo "=== Practical 2: File Upload ==="
echo

# ---- VULNERABLE ------------------------------------------------------------
clean; start_mode vulnerable "$APP"
c1=$(curl -s -o /dev/null -w '%{http_code}' -F "avatar=@$S/evil.html" "http://localhost:$PORT/upload")
ct=$(curl -sI "http://localhost:$PORT/uploads/evil.html" | awk 'tolower($1)=="content-type:"{print $2}' | tr -d '\r' | cut -d';' -f1)
c2=$(curl -s -o /dev/null -w '%{http_code}' -F "avatar=@$S/shell.php" "http://localhost:$PORT/upload")
echo "[VULNERABLE] upload evil.html -> HTTP $c1, served back as \"$ct\"   => stored XSS"
echo "[VULNERABLE] upload shell.php -> HTTP $c2   => web shell stored"
stop_mode
echo

# ---- SECURE ----------------------------------------------------------------
clean; start_mode secure "$APP"
r1=$(curl -s -o outputs/up-evil.html -w '%{http_code}' -F "avatar=@$S/evil.html" "http://localhost:$PORT/upload")
r2=$(curl -s -o outputs/up-fake.html -w '%{http_code}' -F "avatar=@$S/fake-image.png" "http://localhost:$PORT/upload")
r3=$(curl -s -o outputs/up-real.html -w '%{http_code}' -F "avatar=@$S/real-image.png" "http://localhost:$PORT/upload")
grep -q 'not allowed' outputs/up-evil.html && m1='extension ".html" not allowed' || m1='?'
grep -q 'signature check failed' outputs/up-fake.html && m2='signature check failed (not a real image)' || m2='?'
grep -q 'accepted and stored' outputs/up-real.html && m3='accepted, stored as random .png' || m3='?'
echo "[SECURE] upload evil.html      -> HTTP $r1   => blocked: $m1"
echo "[SECURE] upload fake-image.png -> HTTP $r2   => blocked: $m2"
echo "[SECURE] upload real-image.png -> HTTP $r3   => $m3"
stop_mode; clean
echo

[ "$c1" = "200" ] && [ "$ct" = "text/html" ] && [ "$r1" = "400" ] && [ "$r2" = "400" ] && [ "$r3" = "200" ] \
  && echo "RESULT: malicious uploads accepted when vulnerable, blocked when secure  [PASS]" \
  || echo "RESULT: unexpected outcome  [FAIL]"
