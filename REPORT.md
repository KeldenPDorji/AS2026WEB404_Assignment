## 1. Introduction

This report documents five of the seven practical tasks from the WEB404
assignment. Each task sets up a deliberately **vulnerable** web application,
demonstrates a working attack against it, and then implements and verifies a
**secure** version in which the same attack is blocked.

Every application is a small Node.js / Express program that runs in one of two
modes selected by a `MODE` environment variable:

- `MODE=vulnerable`: the flaw is present, so the attack succeeds.
- `MODE=secure`: the mitigation is in place, so the same attack fails while
  legitimate use still works.

### 1.1 Tasks completed

| # | Practical | Folder | Assignment requirement |
|---|-----------|--------|------------------------|
| 1 | CSRF | `01-CSRF/` | **6**: Create a CSRF vulnerable form, then implement CSRF tokens |
| 2 | File Upload | `02-File-Upload/` | **3**: Secure a file upload feature against malicious uploads |
| 3 | SQL Injection | `03-SQL-Injection/` | **5**: Vulnerable app plus various SQL injection attacks |
| 4 | Command Injection | `04-Command-Injection/` | **2**: CLI in a web app plus command injection safeguards |
| 5 | JWT | `05-JWT/` | **7**: JWT auth, common JWT attacks, secure handling |

Requirements **1 (Nikto assessment)** and **4 (WAF)** were not attempted in this
submission.

### 1.2 Methodology and evidence

Each practical is proven by a self-contained verification script in `scripts/`.
A script starts the app in vulnerable mode, runs the real attack with `curl`,
records the result, then restarts the app in secure mode and runs the identical
attack. It prints a compact before and after comparison ending in `[PASS]`. The
screenshot of each script's output is the evidence for that practical, stored in
`screenshots/`. Servers are started and stopped automatically; readiness is
awaited deterministically (by polling the HTTP endpoint), never with a blind
sleep.

## 2. Environment and setup

| Component | Value |
|-----------|-------|
| OS | macOS (Darwin 25.6) |
| Runtime | Node.js v24.11.1 (uses the built in `node:sqlite` module) |
| Framework | Express 4; `multer` for uploads |
| Target host | `http://localhost:3000` (one app at a time) |

```bash
npm install                                   # install dependencies
MODE=vulnerable npm run csrf                  # csrf | upload | sqli | cmdi | jwt
MODE=secure     npm run cmdi
bash scripts/verify-04-cmdi.sh                # automated proof for one practical
```

Project layout:

```
01-CSRF/  02-File-Upload/  03-SQL-Injection/  04-Command-Injection/  05-JWT/
scripts/   verify-0X-*.sh  (+ lib.sh)         # automated evidence
screenshots/                                  # captured evidence
```

## 3. Practical 1: Cross-Site Request Forgery (Requirement 6)

### 3.1 The application
A "SecureBank" app where a logged in user (`alice`) can transfer money via
`POST /transfer`. The attacker page is served from a different origin
(`http://localhost:4000`, `01-CSRF/evil.html`) to simulate a real cross-site
attack.

### 3.2 The vulnerability
In vulnerable mode `POST /transfer` trusts **any** request that carries the
session cookie. It never checks that the request came from the bank's own form.
Because the session cookie defaults to `SameSite=Lax`, a cross-site form POST
still sends it, so a malicious page can forge a transfer while the victim is
logged in.

### 3.3 The attack
The forged request carries the victim's session cookie but **no CSRF token**:

```bash
curl -b jar -X POST http://localhost:3000/transfer -d 'to=attacker&amount=500'
```

In vulnerable mode this returns **HTTP 200** and the transfer of $500 to
`attacker` completes, as shown in **`screenshots/01-csrf.png`**.

### 3.4 The mitigation
Secure mode issues a random token for each session and requires it on every
state-changing request, compared in constant time:

```js
req.session.csrfToken = crypto.randomBytes(24).toString('hex');  // one per session
// on POST /transfer:
const ok = expected.length > 0 && sent.length === expected.length &&
           crypto.timingSafeEqual(Buffer.from(sent), Buffer.from(expected));
if (!ok) return res.status(403).send(/* CSRF validation failed */);
```

### 3.5 Result
As shown in **`screenshots/01-csrf.png`**:

- **Vulnerable**: forged POST (cookie, no token) returns HTTP 200, transfer completed.
- **Secure**: forged POST (cookie, no token) returns HTTP 403, "CSRF validation failed".
- **Secure**: legitimate POST with the valid token returns HTTP 200, transfer completed.

The attacker cannot read the token (it is tied to the victim's session and is
never exposed cross-origin), so the forgery is blocked while genuine users are
unaffected. **[PASS]**

![CSRF verification](screenshots/01-csrf.png)

The same attack is visible in the browser. After logging in as `alice` and then
visiting the attacker page, the bank dashboard shows the forged transfer of $500
to `attacker` completed, the balance dropped to $500, and the transaction flagged
`UNAUTHORIZED (CSRF)`:

![CSRF attack in the browser](screenshots/01-csrf-browser.png)

## 4. Practical 2: Secure File Upload (Requirement 3)

### 4.1 The application
A profile picture uploader (`POST /upload`) that stores files and serves them
back from `/uploads/...`.

### 4.2 The vulnerability
In vulnerable mode the file is written straight to disk under the name chosen by
the uploader, and the folder is served statically. An uploaded `.html` file is
therefore served as `text/html` and its JavaScript executes in the site's origin
(**stored XSS**); an uploaded `.php` web shell is stored as is.

### 4.3 The attack
```bash
curl -F 'avatar=@02-File-Upload/samples/evil.html' http://localhost:3000/upload
curl -I http://localhost:3000/uploads/evil.html      # Content-Type: text/html
```

As shown in **`screenshots/02-file-upload.png`**, `evil.html` is accepted
(HTTP 200) and served back as `text/html` (the stored XSS condition), and
`shell.php` is likewise stored.

### 4.4 The mitigation
Secure mode validates each upload on four independent axes before writing it, and
serves it safely:

```js
const ALLOWED_EXT  = ['.png', '.jpg', '.jpeg', '.gif'];        // 1. extension allow-list
const ALLOWED_MIME = ['image/png', 'image/jpeg', 'image/gif']; // 2. MIME allow-list
// 3. magic-byte (file signature) check on the real bytes:
function detectImage(buf) { /* checks PNG/JPG/GIF headers */ }
// 4. size limit via multer { limits: { fileSize: 2 MB } }
const safeName = crypto.randomBytes(8).toString('hex') + det.ext;  // random name
res.setHeader('X-Content-Type-Options', 'nosniff');                // safe serving
```

The decisive check is the **magic-byte check**: `fake-image.png` is HTML content
merely renamed to `.png`, which a filter that only looks at the extension would
miss; the signature check catches it.

### 4.5 Result
As shown in **`screenshots/02-file-upload.png`**:

- **Vulnerable**: `evil.html` returns HTTP 200, served as `text/html` (stored XSS);
  `shell.php` returns HTTP 200 (web shell stored).
- **Secure**: `evil.html` returns **HTTP 400** (extension not allowed);
  `fake-image.png` returns **HTTP 400** (signature check failed);
  `real-image.png` returns **HTTP 200** (accepted, stored under a random name).

Malicious files are rejected while a genuine image is still accepted. **[PASS]**

![File upload verification](screenshots/02-file-upload.png)

In the browser, uploading `evil.html` in vulnerable mode and opening it runs the
attacker's JavaScript in the site's own origin: the page fires a JavaScript
`alert` built from `document.cookie`, confirming stored XSS (a real attacker
would exfiltrate the session cookie instead of showing it):

![Stored XSS alert in the browser](screenshots/02-upload-browser.png)

## 5. Practical 3: SQL Injection (Requirement 5)

### 5.1 The application
A shop with a login (`POST /login`) and a product search (`GET /search`), backed
by an in-memory SQLite database. The app displays the exact SQL it runs so the
injection is visible.

### 5.2 The vulnerability
In vulnerable mode both queries are built by **string concatenation**, so user
input becomes part of the SQL code:

```js
sql = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;
```

### 5.3 The attacks
Two classic attacks are demonstrated.

1. **Authentication bypass (tautology)** with username `' OR '1'='1' -- `:
   ```bash
   curl -X POST http://localhost:3000/login --data-urlencode "username=' OR '1'='1' -- " --data-urlencode 'password=x'
   ```
   The `OR '1'='1'` makes the `WHERE` clause always true and `--` comments out
   the password check, logging in as the first user (`alice`, admin) with no
   password.

2. **UNION based extraction** with the search term
   `' UNION SELECT id, username, password, role FROM users-- `. This appends the
   users table to the product results, dumping every user's password through the
   search page.

As shown in **`screenshots/03-sql-injection.png`**, the login returns
"Logged in as alice (role: admin)" and the search leaks the passwords
`hunter2`, `p@ssw0rd`, `S3cr3t!`.

### 5.4 The mitigation
Secure mode uses **parameterized (prepared) statements**, so input is always
data and never code:

```js
db.prepare('SELECT * FROM users WHERE username = ? AND password = ?').get(username, password);
db.prepare('SELECT id,name,price,description FROM products WHERE name LIKE ?').all(`%${q}%`);
```

Raw database errors are also no longer returned to the client, which removes the
aid for error-based injection.

### 5.5 Result
As shown in **`screenshots/03-sql-injection.png`**:

- **Vulnerable**: the bypass logs in as `alice (admin)`; the UNION payload dumps
  all passwords.
- **Secure**: the same bypass payload returns "Invalid credentials"; the same
  UNION payload returns "No results" (the payload is treated as a literal search
  string).

**[PASS]**

![SQL injection verification](screenshots/03-sql-injection.png)

In the browser, the UNION payload makes the product search return every user row,
exposing each password in the price column (`S3cr3t!`, `hunter2`, `p@ssw0rd`),
with the injected query shown beneath the results:

![SQL injection in the browser](screenshots/03-sqli-browser.png)

## 6. Practical 4: Command Injection (Requirement 2)

### 6.1 The application
A "Network Diagnostics" web console that lets a user ping a host, a common
pattern where a web app shells out to the operating system. A browser UI is at
`/`; a JSON API at `/api/ping?host=<host>` is used for scriptable evidence.

### 6.2 The vulnerability
In vulnerable mode the host is concatenated into a command string and run through
a shell with `child_process.exec`:

```js
const cmd = `ping -c 1 -t 5 ${host}`;
exec(cmd, ...);        // runs via /bin/sh, so shell metacharacters are interpreted
```

Shell metacharacters (`;` `|` `&` `$()` `` ` ``) therefore let an attacker append
arbitrary commands.

### 6.3 The attack
```bash
curl 'http://localhost:3000/api/ping?host=127.0.0.1%3Bid'   # host = 127.0.0.1;id
```

The server runs `ping -c 1 -t 5 127.0.0.1; id`, so after the ping the injected
`id` executes. As shown in **`screenshots/04-command-injection.png`**, the
response includes `uid=501(keldendrac) ...`, which proves arbitrary command
execution on the server. (`&& whoami`, `| id`, and `$(id)` work equally.)

### 6.4 The mitigation
Secure mode applies a strict input allow-list and runs the command **without a
shell**, passing the host as a single literal argument:

```js
const VALID_HOST = /^[a-zA-Z0-9.-]{1,253}$/;        // 1. allow-list: no shell metachars
if (!VALID_HOST.test(host)) return reject;
execFile('ping', ['-c','1','-t','5', host], ...);   // 2. no shell; fixed argument array
```

`execFile` does not spawn `/bin/sh`, so even if a metacharacter reached it, the
value would be handed to `ping` as one harmless argument rather than interpreted.

### 6.5 Result
As shown in **`screenshots/04-command-injection.png`**:

- **Vulnerable**: `host=127.0.0.1;id` runs the injected `id`
  (`uid=501(keldendrac)`), i.e. remote command execution.
- **Secure**: the same payload returns `ok=false`, "not a valid hostname or IP
  address" (the `id` never runs); a valid `host=127.0.0.1` returns `ok=true`
  (ping succeeds).

The attack is blocked while legitimate diagnostics still work. **[PASS]**

![Command injection verification](screenshots/04-command-injection.png)

## 7. Practical 5: JWT Authentication (Requirement 7)

### 7.1 The application
A login that issues a JSON Web Token (HS256) and two protected endpoints: `/me`
(any logged in user) and `/admin` (admins only). JWT is hand built with Node's
`crypto` so the verifier logic is fully visible. `attack.js` is the attacker's
token forger and needs **no** knowledge of the signing secret.

### 7.2 The vulnerability
In vulnerable mode the server **trusts** the token: it base64 decodes the payload
and never verifies the signature, and it honours `alg:"none"`:

```js
function verifyVulnerable(token) {
  const [h, p] = token.split('.');
  return JSON.parse(fromB64url(p).toString('utf8'));  // no signature check at all
}
```

### 7.3 The attacks
Two common JWT attacks are demonstrated. Both start from a token for `bob`
(role `user`), who is correctly refused at `/admin`.

1. **Tampering / privilege escalation**: flip `role` to `admin` in the payload,
   leaving the old signature untouched.
   ```bash
   FORGED=$(node 05-JWT/attack.js tamper "$TOKEN")
   curl http://localhost:3000/admin -H "Authorization: Bearer $FORGED"
   ```
2. **`alg:"none"` forgery**: craft a brand new admin token with header
   `{"alg":"none"}` and an empty signature.
   ```bash
   NONE=$(node 05-JWT/attack.js none)
   curl http://localhost:3000/admin -H "Authorization: Bearer $NONE"
   ```

As shown in **`screenshots/05-jwt.png`**, both return **HTTP 200** and the admin
secret in vulnerable mode.

### 7.4 The mitigation
Secure mode verifies the token properly:

```js
if (header.alg !== 'HS256') throw new Error('alg rejected');        // 1. pin algorithm
const expected = hmac(`${h}.${p}`);                                 // 2. recompute HMAC
if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) throw; // constant time
if (payload.exp && now > payload.exp) throw new Error('expired');   // 3. enforce exp
```

Pinning `alg` to `HS256` defeats the `alg:none` and algorithm confusion attacks;
recomputing and comparing the HMAC defeats tampering; the secret never leaves the
server, so a valid token cannot be forged offline.

### 7.5 Result
As shown in **`screenshots/05-jwt.png`**:

- **Vulnerable**: the tampered `role=admin` token returns HTTP 200 (escalation);
  the `alg:none` forged admin token returns HTTP 200 (signature bypass).
- **Secure**: the tampered token returns **HTTP 401** "signature verification
  failed"; `alg:none` returns **HTTP 401** `alg "none" rejected`; the legitimate
  `alice` (admin) returns **HTTP 200** (real admin still works).

**[PASS]**

![JWT verification](screenshots/05-jwt.png)

## 8. Conclusion

All five practicals were completed. Each demonstrates a working attack against a
vulnerable build and the same attack being neutralised in a secure build, with
legitimate functionality preserved.

| Practical | Attack (vulnerable) | Defense (secure) | Evidence |
|-----------|---------------------|------------------|----------|
| CSRF (Req 6) | Forged cross-site transfer | Session CSRF token, constant-time check | `01-csrf.png` |
| File Upload (Req 3) | Stored XSS and web shell upload | Allow-list, MIME, magic byte, size, random name, nosniff | `02-file-upload.png` |
| SQL Injection (Req 5) | Auth bypass and UNION dump | Parameterized queries, no error leakage | `03-sql-injection.png` |
| Command Injection (Req 2) | RCE via `;id` | Input allow-list plus `execFile` (no shell) | `04-command-injection.png` |
| JWT (Req 7) | Tampering and `alg:none` forgery | Pin `alg`, verify HMAC, enforce `exp` | `05-jwt.png` |

The recurring lesson across all five is that user input must never be trusted as
code or as an authenticated instruction. It must be validated against an
allow-list, bound as data (parameters or argument arrays), and every security
decision (a transfer, an admin action, a stored file) must be verified on the
server rather than inferred from a cookie, a filename, or an unverified token.

Requirements 1 (Nikto vulnerability assessment) and 4 (Web Application Firewall)
were not included in this submission.
