// ============================================================================
//  Practical 2 - Secure File Upload
//  Requirement 3: Develop a file upload feature and implement security
//  measures to prevent malicious file uploads.
//
//     MODE=vulnerable  ->  accepts ANY file, keeps its name, serves it back
//                          (a malicious .html/.svg becomes stored XSS; a
//                           .php "webshell" is happily stored)
//     MODE=secure      ->  extension allow-list + MIME check + magic-byte
//                          (file signature) check + size limit + random name
//                          + safe serving headers
//
//  Runs on http://localhost:3000
// ============================================================================

const express = require('express');
const multer = require('multer');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');

const MODE = (process.env.MODE || 'vulnerable').toLowerCase();
const PORT = 3000;
const app = express();
const UPLOAD_DIR = path.join(__dirname, 'uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

// ---- Security policy (used in SECURE mode) ---------------------------------
const ALLOWED_EXT = ['.png', '.jpg', '.jpeg', '.gif'];
const ALLOWED_MIME = ['image/png', 'image/jpeg', 'image/gif'];
const MAX_BYTES = 2 * 1024 * 1024; // 2 MB

// Inspect the file's real content (first bytes) - this defeats a malicious
// file that was simply renamed to look like an image.
function detectImage(buf) {
  if (buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47)
    return { ext: '.png', mime: 'image/png' };
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff)
    return { ext: '.jpg', mime: 'image/jpeg' };
  if (buf.length >= 4 && buf[0] === 0x47 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x38)
    return { ext: '.gif', mime: 'image/gif' };
  return null;
}

// ---- Multer config differs per mode ----------------------------------------
let upload;
if (MODE === 'secure') {
  // Keep the file in memory so we can validate it BEFORE writing to disk.
  upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: MAX_BYTES } });
} else {
  // VULNERABLE: write straight to disk keeping the attacker-chosen filename.
  const storage = multer.diskStorage({
    destination: UPLOAD_DIR,
    filename: (req, file, cb) => cb(null, file.originalname)
  });
  upload = multer({ storage });
}

// ---- Serving uploaded files -------------------------------------------------
if (MODE === 'secure') {
  // Controlled route: force the detected image content-type and forbid MIME
  // sniffing, so nothing can be tricked into executing as HTML/script.
  app.get('/uploads/:name', (req, res) => {
    const name = path.basename(req.params.name); // block path traversal
    const full = path.join(UPLOAD_DIR, name);
    if (!fs.existsSync(full)) return res.status(404).send('Not found');
    const det = detectImage(fs.readFileSync(full));
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Type', det ? det.mime : 'application/octet-stream');
    res.sendFile(full);
  });
} else {
  // VULNERABLE: serve the raw folder. A .html file is served as text/html and
  // its JavaScript runs in this site's origin => stored XSS.
  app.use('/uploads', express.static(UPLOAD_DIR));
}

const banner = MODE === 'secure'
  ? '<div class="banner secure">MODE: SECURE - validation enabled</div>'
  : '<div class="banner vuln">MODE: VULNERABLE - no validation</div>';

function page(body) {
  const files = fs.readdirSync(UPLOAD_DIR).filter(f => f !== '.gitkeep');
  const list = files.length
    ? files.map(f => `<li><a href="/uploads/${encodeURIComponent(f)}" target="_blank">${f}</a></li>`).join('')
    : '<li class="muted">No files uploaded yet</li>';
  return `<!doctype html><html><head><meta charset="utf-8"><title>File Upload</title>
  <style>
    body{font-family:system-ui,Arial,sans-serif;max-width:640px;margin:32px auto;padding:0 16px;color:#111}
    .banner{padding:10px 14px;border-radius:8px;font-weight:700;margin-bottom:20px}
    .banner.vuln{background:#fdecea;color:#b3261e;border:1px solid #f4b7b1}
    .banner.secure{background:#e7f6ec;color:#1b7f39;border:1px solid #a8e0ba}
    .card{border:1px solid #ddd;border-radius:10px;padding:18px;margin-bottom:18px}
    button{padding:9px 16px;border:0;border-radius:6px;background:#1a73e8;color:#fff;font-weight:600;cursor:pointer}
    .ok{color:#1b7f39;font-weight:700}.err{color:#b3261e;font-weight:700}
    .muted{color:#666;font-size:13px}a{color:#1a73e8}
  </style></head><body>${banner}<h2>Profile picture upload</h2>${body}
  <div class="card"><h3>Uploaded files</h3><ul>${list}</ul></div>
  </body></html>`;
}

const form = `<div class="card">
  <form method="POST" action="/upload" enctype="multipart/form-data">
    <input type="file" name="avatar" required>
    <button type="submit">Upload</button>
  </form>
  <p class="muted">${MODE === 'secure'
    ? 'Allowed: PNG, JPG, GIF images up to 2 MB (verified by file signature).'
    : 'Anything goes in this version.'}</p>
</div>`;

// ---- Routes -----------------------------------------------------------------
app.get('/', (req, res) => res.send(page(form)));

app.post('/upload', (req, res) => {
  upload.single('avatar')(req, res, (err) => {
    // Size limit / multer errors
    if (err) {
      const msg = err.code === 'LIMIT_FILE_SIZE'
        ? `Rejected: file exceeds the ${MAX_BYTES / 1024 / 1024} MB limit.`
        : `Rejected: ${err.message}`;
      return res.status(400).send(page(`<div class="card"><p class="err">${msg}</p></div>${form}`));
    }
    if (!req.file) return res.status(400).send(page(`<div class="card"><p class="err">No file received.</p></div>${form}`));

    // ---- VULNERABLE: already written to disk, just link it -----------------
    if (MODE !== 'secure') {
      return res.send(page(`<div class="card">
        <p class="ok">Uploaded "${req.file.originalname}" with no checks.</p>
        <p><a href="/uploads/${encodeURIComponent(req.file.originalname)}" target="_blank">Open the uploaded file</a></p>
      </div>${form}`));
    }

    // ---- SECURE: validate extension, MIME, magic bytes, then write --------
    const ext = path.extname(req.file.originalname).toLowerCase();
    const reasons = [];
    if (!ALLOWED_EXT.includes(ext)) reasons.push(`extension "${ext || '(none)'}" is not allowed`);
    if (!ALLOWED_MIME.includes(req.file.mimetype)) reasons.push(`MIME type "${req.file.mimetype}" is not allowed`);
    const det = detectImage(req.file.buffer);
    if (!det) reasons.push('file content is not a real PNG/JPG/GIF image (signature check failed)');

    if (reasons.length) {
      return res.status(400).send(page(`<div class="card">
        <p class="err">Upload blocked.</p>
        <ul>${reasons.map(r => `<li>${r}</li>`).join('')}</ul>
      </div>${form}`));
    }

    // Passed all checks: store under a random name with the *detected* extension.
    const safeName = crypto.randomBytes(8).toString('hex') + det.ext;
    fs.writeFileSync(path.join(UPLOAD_DIR, safeName), req.file.buffer);
    return res.send(page(`<div class="card">
      <p class="ok">Valid image accepted and stored safely as "${safeName}".</p>
      <p><a href="/uploads/${safeName}" target="_blank">View image</a></p>
    </div>${form}`));
  });
});

app.listen(PORT, () => {
  console.log(`\n  File upload app running:  http://localhost:${PORT}`);
  console.log(`  MODE = ${MODE.toUpperCase()}\n`);
});
