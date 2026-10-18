# Practical 1: CSRF (Requirement 6)

**Create a CSRF vulnerable form and then implement CSRF tokens to prevent attacks.**

A small "SecureBank" app. A logged-in user can transfer money. In VULNERABLE
mode the transfer endpoint trusts any request that carries the session cookie,
so a malicious page on another origin can forge a transfer. In SECURE mode the
transfer requires a per-session CSRF token, which the attacker cannot know.

## Files
- `app.js`: the victim bank app (http://localhost:3000)
- `attacker-server.js`: serves the malicious page (http://localhost:4000)
- `evil.html`: the malicious auto-submitting page (the CSRF attack)

## How to run

Open **two terminals** from the project root.

Terminal A, the victim bank (choose the mode):
```bash
# Vulnerable version:
MODE=vulnerable node 01-CSRF/app.js
# Secure version:
MODE=secure node 01-CSRF/app.js
```

Terminal B, the attacker site:
```bash
node 01-CSRF/attacker-server.js
```

## Attack flow
1. Go to http://localhost:3000 and log in (alice / password123).
2. In the SAME browser, open http://localhost:4000 (the attacker page).
3. The attacker page silently POSTs a transfer to the bank using your cookie.

- In **vulnerable** mode the transfer succeeds (balance drops, unauthorized txn).
- In **secure** mode the transfer is rejected with **403 CSRF validation failed**.

## The defense (in `app.js`)
- A random token is generated per session (`crypto.randomBytes`) and stored in
  the session.
- Every real form embeds it in a hidden `_csrf` field.
- `POST /transfer` compares the submitted token with the session token using a
  timing-safe comparison; a missing/wrong token returns 403.
