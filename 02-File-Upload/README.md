# Practical 2: Secure File Upload (Requirement 3)

**Develop a file upload feature and implement security measures to prevent
malicious file uploads.**

A profile-picture uploader. In VULNERABLE mode it accepts any file and serves
it back, so an uploaded `.html`/`.svg` runs as script (stored XSS) and a `.php`
web shell would run on a PHP host. In SECURE mode uploads must pass an
extension allow-list, a MIME-type check, a magic-byte (file signature) check
and a size limit; files are stored under a random name and served with
`X-Content-Type-Options: nosniff`.

## Files
- `app.js`: the upload app (http://localhost:3000)
- `samples/`: ready-made test files:
  - `evil.html`: malicious HTML (stored XSS payload)
  - `shell.php`: a fake PHP web shell
  - `fake-image.png`: HTML content renamed to `.png` (defeats extension-only checks)
  - `real-image.png`: a genuine PNG (should be accepted in secure mode)

## How to run
From the project root:
```bash
# Vulnerable version:
MODE=vulnerable node 02-File-Upload/app.js
# Secure version:
MODE=secure node 02-File-Upload/app.js
```
Open http://localhost:3000.

## What to expect
Vulnerable mode:
- Upload `samples/evil.html`, then click "Open the uploaded file" → the script
  runs (an alert box) = stored XSS. `shell.php` is also accepted.

Secure mode:
- `evil.html` → blocked (extension not allowed).
- `fake-image.png` → blocked (signature check fails, it isn't really an image).
- `real-image.png` → accepted and stored as a random `.png` name.

## The defenses (in `app.js`)
1. Extension allow-list (`.png/.jpg/.jpeg/.gif`).
2. MIME-type allow-list.
3. Magic-byte check on the real file content (`detectImage`).
4. Size limit (2 MB) via multer `limits`.
5. Random stored filename (no attacker-controlled names / overwrites).
6. Safe serving: forced content-type + `X-Content-Type-Options: nosniff`.
