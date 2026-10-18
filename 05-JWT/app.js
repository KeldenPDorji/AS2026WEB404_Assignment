// ============================================================================
//  Practical 5 - JWT Authentication (attacks + secure handling)
//  Requirement 7: Develop a JWT-based authentication system, demonstrate common
//  JWT attacks, and implement secure JWT handling.
//
//  JWT is hand-rolled with Node's crypto (HMAC-SHA256) so the difference
//  between a broken and a correct verifier is fully visible - no library hides
//  it.
//
//     MODE=vulnerable  ->  the server TRUSTS the token: it base64-decodes the
//                          payload and never verifies the signature, and it
//                          honours alg:"none". This enables:
//                            * tampering / privilege escalation (flip role)
//                            * forging tokens with alg:"none"
//                            * accepting expired tokens
//     MODE=secure      ->  the server VERIFIES the token: alg must be HS256,
//                          the HMAC signature is recomputed and compared in
//                          constant time, and `exp` is enforced.
//
//  Login:            POST /login   (username, password)   -> { token, role }
//  Who am I:         GET  /me      (Authorization: Bearer <token>)
//  Admin-only data:  GET  /admin   (Authorization: Bearer <token>)
//  Runs on http://localhost:3000
// ============================================================================

const express = require('express');
const crypto = require('crypto');

const MODE = (process.env.MODE || 'vulnerable').toLowerCase();
const PORT = 3000;
const SECRET = 'super-secret-signing-key-demo';   // HMAC key (server-side only)
const TOKEN_TTL = 3600;                            // seconds

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: false }));

// ---- Tiny user "database" --------------------------------------------------
const USERS = {
  alice: { password: 'S3cr3t!', role: 'admin' },
  bob:   { password: 'hunter2', role: 'user'  }
};

// ---- base64url helpers ------------------------------------------------------
const b64url = (buf) => Buffer.from(buf).toString('base64')
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const b64urlJson = (obj) => b64url(JSON.stringify(obj));
const fromB64url = (s) => Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64');

function hmac(signingInput) {
  return b64url(crypto.createHmac('sha256', SECRET).update(signingInput).digest());
}

// ---- Issue a correctly-signed HS256 token ----------------------------------
function issueToken(username, role) {
  const header = { alg: 'HS256', typ: 'JWT' };
  const now = Math.floor(Date.now() / 1000);
  const payload = { sub: username, role, iat: now, exp: now + TOKEN_TTL };
  const signingInput = `${b64urlJson(header)}.${b64urlJson(payload)}`;
  return `${signingInput}.${hmac(signingInput)}`;
}

// ---- VULNERABLE verifier: decode only, never verify ------------------------
// Accepts anything that *looks* like a token. Honours alg:"none". Does not
// check the signature or exp. This is the bug that enables every attack below.
function verifyVulnerable(token) {
  const [h, p] = token.split('.');
  if (!h || !p) throw new Error('malformed token');
  return JSON.parse(fromB64url(p).toString('utf8'));   // trusts the payload blindly
}

// ---- SECURE verifier: enforce alg, signature and exp -----------------------
function verifySecure(token) {
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('token must have 3 parts');
  const [h, p, sig] = parts;

  const header = JSON.parse(fromB64url(h).toString('utf8'));
  if (header.alg !== 'HS256') throw new Error(`alg "${header.alg}" rejected (only HS256)`);

  // Recompute the signature and compare in constant time.
  const expected = hmac(`${h}.${p}`);
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    throw new Error('signature verification failed');
  }

  const payload = JSON.parse(fromB64url(p).toString('utf8'));
  if (payload.exp && Math.floor(Date.now() / 1000) > payload.exp) {
    throw new Error('token has expired');
  }
  return payload;
}

const verify = MODE === 'secure' ? verifySecure : verifyVulnerable;

// ---- Pull + verify the bearer token ----------------------------------------
function authenticate(req) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (!token) throw new Error('no bearer token');
  return verify(token);
}

// ---- Routes -----------------------------------------------------------------
app.get('/', (req, res) => {
  res.type('html').send(`<!doctype html><meta charset="utf-8"><title>JWT demo</title>
  <body style="font-family:system-ui,Arial;max-width:640px;margin:32px auto;padding:0 16px">
  <h2>JWT Auth demo - MODE: ${MODE.toUpperCase()}</h2>
  <p>Login (<code>alice/S3cr3t!</code> = admin, <code>bob/hunter2</code> = user):</p>
  <pre>curl -s -X POST http://localhost:${PORT}/login -d 'username=bob&amp;password=hunter2'</pre>
  <p>Call an endpoint with the token:</p>
  <pre>curl -s http://localhost:${PORT}/admin -H "Authorization: Bearer &lt;token&gt;"</pre>
  </body>`);
});

app.post('/login', (req, res) => {
  const { username = '', password = '' } = req.body;
  const u = USERS[username];
  if (!u || u.password !== password) {
    return res.status(401).json({ ok: false, error: 'invalid credentials' });
  }
  res.json({ ok: true, token: issueToken(username, u.role), role: u.role });
});

app.get('/me', (req, res) => {
  try {
    const claims = authenticate(req);
    res.json({ ok: true, mode: MODE, sub: claims.sub, role: claims.role });
  } catch (e) {
    res.status(401).json({ ok: false, mode: MODE, error: e.message });
  }
});

app.get('/admin', (req, res) => {
  let claims;
  try {
    claims = authenticate(req);
  } catch (e) {
    return res.status(401).json({ ok: false, mode: MODE, error: e.message });
  }
  if (claims.role !== 'admin') {
    return res.status(403).json({ ok: false, mode: MODE, error: `role "${claims.role}" is not admin` });
  }
  res.json({ ok: true, mode: MODE, as: claims.sub, role: claims.role,
             secret: 'TOP SECRET: admin dashboard + all customer records' });
});

app.listen(PORT, () => {
  console.log(`\n  JWT auth demo running:  http://localhost:${PORT}`);
  console.log(`  MODE = ${MODE.toUpperCase()}\n`);
});
