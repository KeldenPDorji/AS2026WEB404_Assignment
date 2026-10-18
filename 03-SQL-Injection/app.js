// ============================================================================
//  Practical 3 - SQL Injection
//  Requirement 5: Set up a vulnerable web application and perform various
//  types of SQL injection attacks.
//
//     MODE=vulnerable  ->  queries are built by string concatenation
//                          (auth bypass, error-based, UNION extraction all work)
//     MODE=secure      ->  parameterized queries (prepared statements) + no
//                          raw error leakage  => injection neutralised
//
//  Runs on http://localhost:3000
// ============================================================================

const express = require('express');
const { DatabaseSync } = require('node:sqlite');

const MODE = (process.env.MODE || 'vulnerable').toLowerCase();
const PORT = 3000;
const app = express();
app.use(express.urlencoded({ extended: false }));

// ---- Seed an in-memory database (resets on every restart) ------------------
const db = new DatabaseSync(':memory:');
db.exec(`
  CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT, email TEXT);
  INSERT INTO users (username,password,role,email) VALUES
    ('alice','S3cr3t!','admin','alice@corp.com'),
    ('bob','hunter2','user','bob@corp.com'),
    ('carol','p@ssw0rd','user','carol@corp.com');
  CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price TEXT, description TEXT);
  INSERT INTO products (name,price,description) VALUES
    ('Laptop','1200','14-inch ultrabook'),
    ('Keyboard','80','mechanical, tactile'),
    ('Monitor','300','27-inch 1440p');
`);

const banner = MODE === 'secure'
  ? '<div class="banner secure">MODE: SECURE - parameterized queries</div>'
  : '<div class="banner vuln">MODE: VULNERABLE - string-concatenated SQL</div>';

function esc(s) { return String(s).replace(/</g, '&lt;').replace(/>/g, '&gt;'); }

function page(body) {
  return `<!doctype html><html><head><meta charset="utf-8"><title>SQLi Demo</title>
  <style>
    body{font-family:system-ui,Arial,sans-serif;max-width:720px;margin:32px auto;padding:0 16px;color:#111}
    .banner{padding:10px 14px;border-radius:8px;font-weight:700;margin-bottom:20px}
    .banner.vuln{background:#fdecea;color:#b3261e;border:1px solid #f4b7b1}
    .banner.secure{background:#e7f6ec;color:#1b7f39;border:1px solid #a8e0ba}
    .card{border:1px solid #ddd;border-radius:10px;padding:18px;margin-bottom:18px}
    input{padding:8px;margin:4px 0;width:100%;box-sizing:border-box}
    button{padding:9px 16px;border:0;border-radius:6px;background:#1a73e8;color:#fff;font-weight:600;cursor:pointer}
    table{width:100%;border-collapse:collapse;margin-top:8px}
    td,th{border-bottom:1px solid #eee;padding:6px;text-align:left;font-size:14px}
    code{background:#f3f3f3;padding:2px 5px;border-radius:4px;font-size:13px;display:block;white-space:pre-wrap;margin:8px 0}
    .ok{color:#1b7f39;font-weight:700}.err{color:#b3261e;font-weight:700}
    .muted{color:#666;font-size:13px}a{color:#1a73e8}
  </style></head><body>${banner}${body}
  <p class="muted"><a href="/">Home</a></p></body></html>`;
}

const home = `
  <div class="card">
    <h3>1) Login</h3>
    <form method="POST" action="/login">
      <label>Username</label><input name="username" placeholder="alice">
      <label>Password</label><input name="password" placeholder="password">
      <button type="submit">Log in</button>
    </form>
    <p class="muted">Try auth bypass: username <code>' OR '1'='1' -- </code></p>
  </div>
  <div class="card">
    <h3>2) Product search</h3>
    <form method="GET" action="/search">
      <input name="q" placeholder="e.g. Laptop">
      <button type="submit">Search</button>
    </form>
    <p class="muted">Try UNION dump: <code>' UNION SELECT id, username, password, role FROM users-- </code></p>
    <p class="muted">Try error-based: a single quote <code>'</code></p>
  </div>`;

app.get('/', (req, res) => res.send(page(home)));

// ---- Login ------------------------------------------------------------------
app.post('/login', (req, res) => {
  const { username = '', password = '' } = req.body;
  let user, sql;
  try {
    if (MODE === 'secure') {
      sql = "SELECT * FROM users WHERE username = ? AND password = ?  [params bound separately]";
      user = db.prepare('SELECT * FROM users WHERE username = ? AND password = ?').get(username, password);
    } else {
      // VULNERABLE: user input is concatenated straight into the SQL string.
      sql = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;
      user = db.prepare(sql).get();
    }
  } catch (e) {
    // VULNERABLE mode leaks the DB error (error-based SQL injection aid).
    return res.send(page(`<div class="card"><p class="err">SQL error:</p>
      <code>${esc(e.message)}</code><p class="muted">Query attempted:</p><code>${esc(sql)}</code></div>`));
  }
  if (user) {
    return res.send(page(`<div class="card">
      <p class="ok">Logged in as ${esc(user.username)} (role: ${esc(user.role)})</p>
      <p class="muted">Query executed:</p><code>${esc(sql)}</code></div>`));
  }
  res.send(page(`<div class="card"><p class="err">Invalid credentials.</p>
    <p class="muted">Query executed:</p><code>${esc(sql)}</code></div>`));
});

// ---- Product search ---------------------------------------------------------
app.get('/search', (req, res) => {
  const q = req.query.q || '';
  let rows, sql;
  try {
    if (MODE === 'secure') {
      sql = "SELECT id,name,price,description FROM products WHERE name LIKE ?  [param: %q%]";
      rows = db.prepare('SELECT id,name,price,description FROM products WHERE name LIKE ?').all(`%${q}%`);
    } else {
      // VULNERABLE: the search term is concatenated into the query.
      sql = `SELECT id,name,price,description FROM products WHERE name LIKE '%${q}%'`;
      rows = db.prepare(sql).all();
    }
  } catch (e) {
    return res.send(page(`<div class="card"><p class="err">SQL error:</p>
      <code>${esc(e.message)}</code><p class="muted">Query attempted:</p><code>${esc(sql)}</code></div>`));
  }
  const body = rows.map(r =>
    `<tr><td>${r.id}</td><td>${esc(r.name)}</td><td>${esc(r.price)}</td><td>${esc(r.description)}</td></tr>`).join('')
    || '<tr><td colspan="4" class="muted">No results</td></tr>';
  res.send(page(`<div class="card">
    <h3>Search results for "${esc(q)}"</h3>
    <table><tr><th>id</th><th>name</th><th>price</th><th>description</th></tr>${body}</table>
    <p class="muted">Query executed:</p><code>${esc(sql)}</code></div>`));
});

app.listen(PORT, () => {
  console.log(`\n  SQL Injection demo running:  http://localhost:${PORT}`);
  console.log(`  MODE = ${MODE.toUpperCase()}\n`);
});
