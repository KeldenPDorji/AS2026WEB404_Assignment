# Practical 5: JWT Authentication (Requirement 7)

> Develop a JWT-based authentication system, demonstrate common JWT attacks, and
> implement secure JWT handling.

The app runs in two modes selected by a `MODE` environment variable:
`MODE=vulnerable` (the flaw is present, the attack succeeds) and `MODE=secure`
(the mitigation is in place, the same attack fails while legitimate use still
works).

## The application
A login that issues a JSON Web Token (HS256) and two protected endpoints: `/me`
(any logged in user) and `/admin` (admins only). JWT is hand built with Node's
`crypto` so the verifier logic is fully visible. `attack.js` is the attacker's
token forger and needs **no** knowledge of the signing secret.

## The vulnerability
In vulnerable mode the server **trusts** the token: it base64 decodes the payload
and never verifies the signature, and it honours `alg:"none"`:

```js
function verifyVulnerable(token) {
  const [h, p] = token.split('.');
  return JSON.parse(fromB64url(p).toString('utf8'));  // no signature check at all
}
```

## The attacks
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

Both return **HTTP 200** and the admin secret in vulnerable mode.

## The mitigation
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

## Result
Run `bash scripts/verify-05-jwt.sh` from the project root:

- **Vulnerable**: the tampered `role=admin` token returns HTTP 200 (escalation);
  the `alg:none` forged admin token returns HTTP 200 (signature bypass).
- **Secure**: the tampered token returns **HTTP 401** "signature verification
  failed"; `alg:none` returns **HTTP 401** `alg "none" rejected`; the legitimate
  `alice` (admin) returns **HTTP 200** (real admin still works).

**[PASS]**

![JWT verification](../screenshots/05-jwt.png)
