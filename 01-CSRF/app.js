// ============================================================================
//  Practical 1 - CSRF (Cross-Site Request Forgery)
//  Requirement 6: Create a CSRF vulnerable form, then implement CSRF tokens.
//
//  A tiny "bank" web app. A logged-in user can transfer money.
//  Run in two modes:
//     MODE=vulnerable  ->  /transfer has NO CSRF protection  (attack works)
//     MODE=secure      ->  /transfer requires a valid CSRF token (attack blocked)
//
//  Victim app runs on http://localhost:3000
//  The attacker page is served separately on http://localhost:4000
//  (see attacker-server.js) to simulate a different origin.
// ============================================================================

const express = require('express');
const session = require('express-session');
const crypto = require('crypto');

const MODE = (process.env.MODE || 'vulnerable').toLowerCase();
const PORT = 3000;
const app = express();

app.use(express.urlencoded({ extended: false }));
app.use(session({
  secret: 'demo-csrf-secret',
  resave: false,
  saveUninitialized: true,
  // NOTE: sameSite is left at the browser default (Lax). This is what allows the
  // cross-origin (same-site, different port) forged POST to still carry the
  // session cookie, so the vulnerable demo is reproducible on http://localhost.
  cookie: { httpOnly: true }
}));

// ---- In-memory "database" (resets when the server restarts) -----------------
const account = { owner: 'alice', balance: 1000 };
const transactions = [];

// ---- Helpers ----------------------------------------------------------------
function csrfToken(req) {
  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(24).toString('hex');
  }
  return req.session.csrfToken;
}

function isLoggedIn(req) {
  return Boolean(req.session.user);
}

const banner = MODE === 'secure'
  ? '<div class="banner secure">MODE: SECURE - CSRF tokens enabled</div>'
  : '<div class="banner vuln">MODE: VULNERABLE - no CSRF protection</div>';

function page(title, body) {
  return `<!doctype html>
<html><head><meta charset="utf-8"><title>${title}</title>
<style>
  body{font-family:system-ui,Arial,sans-serif;max-width:640px;margin:32px auto;padding:0 16px;color:#111}
  .banner{padding:10px 14px;border-radius:8px;font-weight:700;margin-bottom:20px}
  .banner.vuln{background:#fdecea;color:#b3261e;border:1px solid #f4b7b1}
  .banner.secure{background:#e7f6ec;color:#1b7f39;border:1px solid #a8e0ba}
  .card{border:1px solid #ddd;border-radius:10px;padding:18px;margin-bottom:18px}
  .balance{font-size:34px;font-weight:800}
  input{padding:8px;margin:4px 0;width:100%;box-sizing:border-box}
  button{padding:9px 16px;border:0;border-radius:6px;background:#1a73e8;color:#fff;font-weight:600;cursor:pointer}
  table{width:100%;border-collapse:collapse;margin-top:8px}
  td,th{border-bottom:1px solid #eee;padding:6px;text-align:left;font-size:14px}
  .muted{color:#666;font-size:13px}
  a{color:#1a73e8}
</style></head>
<body>${banner}<h2>${title}</h2>${body}</body></html>`;
}

function dashboard(req, notice = '') {
  const rows = transactions.length
    ? transactions.map(t => `<tr><td>${t.to}</td><td>$${t.amount}</td><td class="muted">${t.note}</td></tr>`).join('')
    : '<tr><td colspan="3" class="muted">No transactions yet</td></tr>';

  // The hidden CSRF field only exists in SECURE mode.
  const csrfField = MODE === 'secure'
    ? `<input type="hidden" name="_csrf" value="${csrfToken(req)}">`
    : '';

  return page('SecureBank Dashboard', `
    ${notice}
    <div class="card">
      <div class="muted">Account holder: <b>${account.owner}</b></div>
      <div class="balance">$${account.balance}</div>
    </div>
    <div class="card">
      <h3>Transfer funds</h3>
      <form method="POST" action="/transfer">
        ${csrfField}
        <label>Recipient</label>
        <input name="to" value="bob" required>
        <label>Amount ($)</label>
        <input name="amount" type="number" value="100" required>
        <button type="submit">Send transfer</button>
      </form>
    </div>
    <div class="card">
      <h3>Transaction history</h3>
      <table><tr><th>To</th><th>Amount</th><th>Note</th></tr>${rows}</table>
    </div>
    <p class="muted">Logged in as ${req.session.user}. <a href="/logout">Log out</a></p>
  `);
}

// ---- Routes -----------------------------------------------------------------
app.get('/', (req, res) => {
  if (!isLoggedIn(req)) {
    return res.send(page('SecureBank Login', `
      <div class="card">
        <form method="POST" action="/login">
          <label>Username</label><input name="username" value="alice">
          <label>Password</label><input name="password" type="password" value="password123">
          <button type="submit">Log in</button>
        </form>
        <p class="muted">Demo credentials are pre-filled: alice / password123</p>
      </div>`));
  }
  res.send(dashboard(req));
});

app.post('/login', (req, res) => {
  const { username, password } = req.body;
  if (username === 'alice' && password === 'password123') {
    req.session.user = username;
    return res.redirect('/');
  }
  res.send(page('Login failed', '<p>Invalid credentials. <a href="/">Try again</a></p>'));
});

app.get('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/'));
});

app.post('/transfer', (req, res) => {
  if (!isLoggedIn(req)) return res.status(401).send('Not logged in');

  // ---- SECURE MODE: verify the CSRF token -----------------------------------
  if (MODE === 'secure') {
    const sent = req.body._csrf || '';
    const expected = req.session.csrfToken || '';
    const ok = expected.length > 0 &&
      sent.length === expected.length &&
      crypto.timingSafeEqual(Buffer.from(sent), Buffer.from(expected));
    if (!ok) {
      return res.status(403).send(page('403 Forbidden', `
        <div class="card">
          <p style="color:#b3261e;font-weight:700">CSRF validation failed - request blocked.</p>
          <p class="muted">The request did not include a valid CSRF token, so the
          transfer was rejected. <a href="/">Back to dashboard</a></p>
        </div>`));
    }
  }
  // ---- VULNERABLE MODE: no check at all - any request with the cookie works --

  const amount = Number(req.body.amount) || 0;
  const to = String(req.body.to || 'unknown');
  account.balance -= amount;
  const suspicious = /attacker/i.test(to);
  transactions.unshift({ to, amount, note: suspicious ? 'UNAUTHORIZED (CSRF)' : 'ok' });

  res.send(dashboard(req, `<div class="banner ${suspicious ? 'vuln' : 'secure'}">
    Transfer of $${amount} to "${to}" completed.</div>`));
});

app.listen(PORT, () => {
  console.log(`\n  SecureBank (victim) running:  http://localhost:${PORT}`);
  console.log(`  MODE = ${MODE.toUpperCase()}`);
  console.log(`  (attacker page: run attacker-server.js -> http://localhost:4000)\n`);
});
