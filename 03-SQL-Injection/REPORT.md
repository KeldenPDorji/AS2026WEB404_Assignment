# Practical 3: SQL Injection (Requirement 5)

> Set up a vulnerable web application and perform various types of SQL injection
> attacks.

The app runs in two modes selected by a `MODE` environment variable:
`MODE=vulnerable` (the flaw is present, the attack succeeds) and `MODE=secure`
(the mitigation is in place, the same attack fails while legitimate use still
works).

## The application
A shop with a login (`POST /login`) and a product search (`GET /search`), backed
by an in-memory SQLite database. The app displays the exact SQL it runs so the
injection is visible.

## The vulnerability
In vulnerable mode both queries are built by **string concatenation**, so user
input becomes part of the SQL code:

```js
sql = `SELECT * FROM users WHERE username = '${username}' AND password = '${password}'`;
```

## The attacks
Two classic attacks are demonstrated.

1. **Authentication bypass (tautology)** with username `' OR '1'='1' -- `:
   ```bash
   curl -X POST http://localhost:3000/login --data-urlencode "username=' OR '1'='1' -- " --data-urlencode 'password=x'
   ```
   The `OR '1'='1'` makes the `WHERE` clause always true and `--` comments out
   the password check, logging in as the first user (`alice`, admin) with no
   password.

2. **UNION based extraction** with the search term
   `' UNION SELECT id, username, password, role FROM users-- `. This appends the
   users table to the product results, dumping every user's password through the
   search page.

## The mitigation
Secure mode uses **parameterized (prepared) statements**, so input is always data
and never code:

```js
db.prepare('SELECT * FROM users WHERE username = ? AND password = ?').get(username, password);
db.prepare('SELECT id,name,price,description FROM products WHERE name LIKE ?').all(`%${q}%`);
```

Raw database errors are also no longer returned to the client, which removes the
aid for error-based injection.

## Result
Run `bash scripts/verify-03-sqli.sh` from the project root:

- **Vulnerable**: the bypass logs in as `alice (admin)`; the UNION payload dumps
  all passwords (`hunter2`, `p@ssw0rd`, `S3cr3t!`).
- **Secure**: the same bypass payload returns "Invalid credentials"; the same
  UNION payload returns "No results" (the payload is treated as a literal search
  string).

**[PASS]**

![SQL injection verification](../screenshots/03-sql-injection.png)

In the browser, the UNION payload makes the product search return every user row,
exposing each password in the price column (`S3cr3t!`, `hunter2`, `p@ssw0rd`),
with the injected query shown beneath the results:

![SQL injection in the browser](../screenshots/03-sqli-browser.png)
