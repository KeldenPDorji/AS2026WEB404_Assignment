# Practical 1: Cross-Site Request Forgery (Requirement 6)

> Create a CSRF vulnerable form and then implement CSRF tokens to prevent attacks.

The app runs in two modes selected by a `MODE` environment variable:
`MODE=vulnerable` (the flaw is present, the attack succeeds) and `MODE=secure`
(the mitigation is in place, the same attack fails while legitimate use still
works).

## The application
A "SecureBank" app where a logged in user (`alice`) can transfer money via
`POST /transfer`. The attacker page is served from a different origin
(`http://localhost:4000`, `evil.html`) to simulate a real cross-site attack.

## The vulnerability
In vulnerable mode `POST /transfer` trusts **any** request that carries the
session cookie. It never checks that the request came from the bank's own form.
Because the session cookie defaults to `SameSite=Lax`, a cross-site form POST
still sends it, so a malicious page can forge a transfer while the victim is
logged in.

## The attack
The forged request carries the victim's session cookie but **no CSRF token**:

```bash
curl -b jar -X POST http://localhost:3000/transfer -d 'to=attacker&amount=500'
```

In vulnerable mode this returns **HTTP 200** and the transfer of $500 to
`attacker` completes.

## The mitigation
Secure mode issues a random token for each session and requires it on every
state-changing request, compared in constant time:

```js
req.session.csrfToken = crypto.randomBytes(24).toString('hex');  // one per session
// on POST /transfer:
const ok = expected.length > 0 && sent.length === expected.length &&
           crypto.timingSafeEqual(Buffer.from(sent), Buffer.from(expected));
if (!ok) return res.status(403).send(/* CSRF validation failed */);
```

The attacker cannot read the token (it is tied to the victim's session and is
never exposed cross-origin), so the forgery is blocked while genuine users are
unaffected.

## Result
Run `bash scripts/verify-01-csrf.sh` from the project root:

- **Vulnerable**: forged POST (cookie, no token) returns HTTP 200, transfer completed.
- **Secure**: forged POST (cookie, no token) returns HTTP 403, "CSRF validation failed".
- **Secure**: legitimate POST with the valid token returns HTTP 200, transfer completed.

**[PASS]**

![CSRF verification](../screenshots/01-csrf.png)

The same attack is visible in the browser. After logging in as `alice` and then
visiting the attacker page, the bank dashboard shows the forged transfer of $500
to `attacker` completed, the balance dropped to $500, and the transaction flagged
`UNAUTHORIZED (CSRF)`:

![CSRF attack in the browser](../screenshots/01-csrf-browser.png)
