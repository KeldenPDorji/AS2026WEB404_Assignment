# Practical 2: Secure File Upload (Requirement 3)

> Develop a file upload feature and implement security measures to prevent
> malicious file uploads.

The app runs in two modes selected by a `MODE` environment variable:
`MODE=vulnerable` (the flaw is present, the attack succeeds) and `MODE=secure`
(the mitigation is in place, the same attack fails while legitimate use still
works).

## The application
A profile picture uploader (`POST /upload`) that stores files and serves them
back from `/uploads/...`.

## The vulnerability
In vulnerable mode the file is written straight to disk under the name chosen by
the uploader, and the folder is served statically. An uploaded `.html` file is
therefore served as `text/html` and its JavaScript executes in the site's origin
(**stored XSS**); an uploaded `.php` web shell is stored as is.

## The attack
```bash
curl -F 'avatar=@samples/evil.html' http://localhost:3000/upload
curl -I http://localhost:3000/uploads/evil.html      # Content-Type: text/html
```

`evil.html` is accepted (HTTP 200) and served back as `text/html` (the stored XSS
condition), and `shell.php` is likewise stored.

## The mitigation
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

## Result
Run `bash scripts/verify-02-upload.sh` from the project root:

- **Vulnerable**: `evil.html` returns HTTP 200, served as `text/html` (stored XSS);
  `shell.php` returns HTTP 200 (web shell stored).
- **Secure**: `evil.html` returns **HTTP 400** (extension not allowed);
  `fake-image.png` returns **HTTP 400** (signature check failed);
  `real-image.png` returns **HTTP 200** (accepted, stored under a random name).

**[PASS]**

![File upload verification](../screenshots/02-file-upload.png)

In the browser, uploading `evil.html` in vulnerable mode and opening it runs the
attacker's JavaScript in the site's own origin: the page fires a JavaScript
`alert` built from `document.cookie`, confirming stored XSS (a real attacker
would exfiltrate the session cookie instead of showing it):

![Stored XSS alert in the browser](../screenshots/02-upload-browser.png)
