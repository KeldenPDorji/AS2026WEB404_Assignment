# Practical 3: SQL Injection (Requirement 5)

**Set up a vulnerable web application and perform various types of SQL
injection attacks.**

A small shop app with a login and a product search. In VULNERABLE mode both
build SQL by concatenating user input, so several classic injection attacks
work. In SECURE mode both use parameterized (prepared) statements and stop
leaking database errors, which neutralises the attacks.

The app displays the exact SQL it ran, so the injection is visible on screen.

## How to run
From the project root:
```bash
# Vulnerable version:
MODE=vulnerable node 03-SQL-Injection/app.js
# Secure version:
MODE=secure node 03-SQL-Injection/app.js
```
Open http://localhost:3000. (In-memory DB, reset on every restart.)

## Attacks to perform (vulnerable mode)

1. **Authentication bypass (tautology).** In Login, set username to:
   ```
   ' OR '1'='1' --
   ```
   password: anything. You are logged in as **alice (admin)** without a password.

2. **Error-based.** In Product search, enter a single quote `'`. The app leaks
   a raw SQL syntax error, confirming the field is injectable.

3. **UNION-based data extraction.** In Product search, enter:
   ```
   ' UNION SELECT id, username, password, role FROM users--
   ```
   The results table now lists every user; the **price** column shows their
   **password**: the credentials database is dumped through the search page.

## The defenses (secure mode, in `app.js`)
- Login uses `db.prepare('... WHERE username = ? AND password = ?').get(u, p)`.
- Search uses `db.prepare('... WHERE name LIKE ?').all('%' + q + '%')`.
- User input is sent as **parameters**, never as SQL code, so `' OR '1'='1`
  and `UNION SELECT ...` are treated as literal search text (Invalid
  credentials / No results).
- Database errors are no longer shown to the user.

Seeded credentials (for the legitimate-login screenshot): `alice / S3cr3t!`.
