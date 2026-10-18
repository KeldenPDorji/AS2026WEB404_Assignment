# Practical 5: JWT Authentication (Requirement 7)

**Develop a JWT-based authentication system, demonstrate common JWT attacks, and
implement secure JWT handling.**

A login issues a JSON Web Token (HS256), and two endpoints read it: `/me`
(any logged-in user) and `/admin` (admins only). JWT is hand-rolled with Node's
`crypto` so the difference between a broken and a correct verifier is fully
visible.

- **VULNERABLE mode**: the server *trusts* the token: it base64-decodes the
  payload and **never verifies the signature**, and it honours `alg:"none"`.
- **SECURE mode**: the server *verifies* the token: `alg` must be `HS256`, the
  HMAC signature is recomputed and compared in constant time, and `exp` is
  enforced.

## Files
- `app.js`: the auth server (http://localhost:3000)
- `attack.js`: the attacker's token forger (needs **no** secret)

## How to run
From the project root:
```bash
# Vulnerable version:
MODE=vulnerable node 05-JWT/app.js
# Secure version:
MODE=secure node 05-JWT/app.js
```

Accounts: `alice / S3cr3t!` (admin), `bob / hunter2` (user).

## Legitimate use
```bash
# Log in as the low-privilege user "bob" and keep his token
TOKEN=$(curl -s -X POST http://localhost:3000/login -d 'username=bob&password=hunter2' | jq -r .token)

# bob can see himself...
curl -s http://localhost:3000/me    -H "Authorization: Bearer $TOKEN"
# ...but is correctly refused at /admin (role "user" is not admin)
curl -s http://localhost:3000/admin -H "Authorization: Bearer $TOKEN"
```

## Attack 1: tampering / privilege escalation
The attacker takes bob's token and flips `role` to `admin`, leaving the old
signature in place:
```bash
FORGED=$(node 05-JWT/attack.js tamper "$TOKEN")
curl -s http://localhost:3000/admin -H "Authorization: Bearer $FORGED"
```
- **Vulnerable:** returns the admin secret; the signature was never checked.
- **Secure:** `401 signature verification failed`.

## Attack 2: `alg:"none"` forgery
The attacker forges a brand-new admin token with no signature at all:
```bash
NONE=$(node 05-JWT/attack.js none)
curl -s http://localhost:3000/admin -H "Authorization: Bearer $NONE"
```
- **Vulnerable:** returns the admin secret; `alg:none` was honoured.
- **Secure:** `401 alg "none" rejected (only HS256)`.

## The defenses (secure mode, in `app.js` → `verifySecure`)
1. **Pin the algorithm.** Reject any header whose `alg` is not `HS256`; this
   kills the `alg:none` attack and `alg`-confusion attacks.
2. **Verify the signature.** Recompute `HMAC-SHA256(header.payload, secret)` and
   compare with `crypto.timingSafeEqual` (constant-time, no early-exit leak).
   Any tampering changes the payload, so the signature no longer matches → 401.
3. **Enforce `exp`.** Expired tokens are rejected (the vulnerable verifier
   ignores `exp`, so stolen old tokens live forever).
4. The signing secret stays on the server and is never sent to the client, so a
   correct token cannot be forged offline. (A weak/guessable secret would let an
   attacker brute-force it and re-sign, so use a long random secret.)
