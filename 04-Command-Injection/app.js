// ============================================================================
//  Practical 4 - Command Injection
//  Requirement 2: Create a command-line interface in a web application and
//  implement safeguards against command injection.
//
//  A "Network Diagnostics" web console. The user types a host and the server
//  runs `ping` against it and shows the output - a classic place where web
//  apps shell out to the operating system.
//
//     MODE=vulnerable  ->  the host is concatenated into a shell command and
//                          run with child_process.exec() (a shell), so shell
//                          metacharacters ( ; | & $() `` ) let the attacker
//                          run ANY command on the server.
//     MODE=secure      ->  the host is validated against a strict allow-list
//                          and the command is run with execFile() using an
//                          argument array and NO shell, so metacharacters are
//                          passed as a literal (harmless) argument.
//
//  Browser UI:  http://localhost:3000
//  JSON API:    http://localhost:3000/api/ping?host=<host>   (used for curl)
// ============================================================================

const express = require('express');
const { exec, execFile } = require('child_process');

const MODE = (process.env.MODE || 'vulnerable').toLowerCase();
const PORT = 3000;
const app = express();
app.use(express.urlencoded({ extended: false }));

// ping arguments: 1 packet, give up after 5 seconds (macOS/BSD ping).
const PING_ARGS = ['-c', '1', '-t', '5'];
const MAX_OUTPUT = 4000;

// A host is only ever letters, digits, dots and hyphens (DNS names + IPv4).
// This allow-list has no shell metacharacters in it at all.
const VALID_HOST = /^[a-zA-Z0-9.-]{1,253}$/;

// Run the diagnostic. Returns { cmd, ok, output } via the callback.
function runPing(host, cb) {
  if (MODE === 'secure') {
    // ---- SECURE: validate, then run with NO shell -------------------------
    if (!VALID_HOST.test(host)) {
      return cb({
        cmd: `execFile("ping", [${PING_ARGS.map(a => `"${a}"`).join(', ')}, "${host}"])`,
        ok: false,
        output: `Rejected: "${host}" is not a valid hostname or IP address.\n` +
                `Only letters, digits, dots and hyphens are allowed, so shell\n` +
                `metacharacters ( ; | & $ \` ) can never reach a shell.`
      });
    }
    // execFile does not spawn a shell; the host is a single literal argument.
    execFile('ping', [...PING_ARGS, host], { timeout: 7000 }, (err, stdout, stderr) => {
      cb({
        cmd: `ping ${PING_ARGS.join(' ')} ${host}   (execFile, no shell)`,
        ok: !err,
        output: ((stdout || '') + (stderr || '')).slice(0, MAX_OUTPUT) || '(no output)'
      });
    });
  } else {
    // ---- VULNERABLE: build a shell string by concatenation ----------------
    const cmd = `ping ${PING_ARGS.join(' ')} ${host}`;
    exec(cmd, { timeout: 7000 }, (err, stdout, stderr) => {
      cb({
        cmd: `${cmd}   (exec, via /bin/sh)`,
        ok: !err,
        output: ((stdout || '') + (stderr || '')).slice(0, MAX_OUTPUT) || '(no output)'
      });
    });
  }
}

// ---- HTML shell (matches the other practicals' look) -----------------------
const banner = MODE === 'secure'
  ? '<div class="banner secure">MODE: SECURE - validated + execFile (no shell)</div>'
  : '<div class="banner vuln">MODE: VULNERABLE - exec() with string concatenation</div>';

function esc(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;'); }

function page(body) {
  return `<!doctype html><html><head><meta charset="utf-8"><title>Network Diagnostics</title>
  <style>
    body{font-family:system-ui,Arial,sans-serif;max-width:720px;margin:32px auto;padding:0 16px;color:#111}
    .banner{padding:10px 14px;border-radius:8px;font-weight:700;margin-bottom:20px}
    .banner.vuln{background:#fdecea;color:#b3261e;border:1px solid #f4b7b1}
    .banner.secure{background:#e7f6ec;color:#1b7f39;border:1px solid #a8e0ba}
    .card{border:1px solid #ddd;border-radius:10px;padding:18px;margin-bottom:18px}
    input{padding:8px;margin:4px 0;width:100%;box-sizing:border-box;font-family:ui-monospace,Menlo,monospace}
    button{padding:9px 16px;border:0;border-radius:6px;background:#1a73e8;color:#fff;font-weight:600;cursor:pointer}
    pre{background:#0b1021;color:#d6e2ff;padding:12px;border-radius:8px;overflow:auto;font-size:13px}
    code{background:#f3f3f3;padding:2px 5px;border-radius:4px;font-size:13px}
    .ok{color:#1b7f39;font-weight:700}.err{color:#b3261e;font-weight:700}
    .muted{color:#666;font-size:13px}a{color:#1a73e8}
  </style></head><body>${banner}<h2>Network Diagnostics Console</h2>${body}
  <p class="muted"><a href="/">Home</a></p></body></html>`;
}

const form = `<div class="card">
  <h3>Ping a host</h3>
  <form method="GET" action="/ping">
    <label>Host or IP</label>
    <input name="host" value="127.0.0.1" required>
    <button type="submit">Run ping</button>
  </form>
  <p class="muted">${MODE === 'secure'
    ? 'Only valid hostnames / IPs are accepted; the command runs without a shell.'
    : 'Try an injection: <code>127.0.0.1; id</code> or <code>127.0.0.1; cat /etc/passwd</code>'}</p>
</div>`;

// ---- Routes -----------------------------------------------------------------
app.get('/', (req, res) => res.send(page(form)));

// Browser result page.
app.get('/ping', (req, res) => {
  const host = String(req.query.host || '');
  runPing(host, (r) => {
    res.send(page(`<div class="card">
      <p class="muted">Command run on the server:</p>
      <pre>$ ${esc(r.cmd)}</pre>
      <p class="${r.ok ? 'ok' : 'err'}">${r.ok ? 'Command succeeded' : 'Command failed / rejected'}</p>
      <pre>${esc(r.output)}</pre>
    </div>${form}`));
  });
});

// JSON API (used by curl for compact, scriptable evidence).
app.get('/api/ping', (req, res) => {
  const host = String(req.query.host || '');
  runPing(host, (r) => res.json({ mode: MODE, host, ...r }));
});

app.listen(PORT, () => {
  console.log(`\n  Network Diagnostics app running:  http://localhost:${PORT}`);
  console.log(`  MODE = ${MODE.toUpperCase()}`);
  console.log(`  JSON API: http://localhost:${PORT}/api/ping?host=127.0.0.1\n`);
});
