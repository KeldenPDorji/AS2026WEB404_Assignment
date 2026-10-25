# AS2026WEB404: Web Security Practicals

Five practicals from the WEB404 assignment. Each is a small Node.js / Express
app that runs in two modes via a `MODE` environment variable:

- `MODE=vulnerable`: the flaw is present and the attack succeeds.
- `MODE=secure`: the defense is in place and the same attack is blocked.

| # | Folder | Requirement |
|---|--------|-------------|
| 1 | [01-CSRF/](01-CSRF/) | **6**: Create a CSRF vulnerable form, then implement CSRF tokens |
| 2 | [02-File-Upload/](02-File-Upload/) | **3**: Secure file upload against malicious uploads |
| 3 | [03-SQL-Injection/](03-SQL-Injection/) | **5**: Vulnerable app + various SQL injection attacks |
| 4 | [04-Command-Injection/](04-Command-Injection/) | **2**: CLI in a web app + command-injection safeguards |
| 5 | [05-JWT/](05-JWT/) | **7**: JWT auth, common JWT attacks, secure JWT handling |

Requirements 1 (Nikto) and 4 (WAF) are not included in this submission.

## Setup
```bash
npm install
```
Requires Node.js 20+ (uses the built-in `node:sqlite` module). Each app listens
on http://localhost:3000, so run one at a time.

## Run (examples)
```bash
MODE=vulnerable npm run csrf     # or: upload | sqli | cmdi | jwt
MODE=secure     npm run cmdi
```

See each folder's `README.md` for the attack walkthrough and the defenses.

## Reports
- [REPORT.md](REPORT.md): the full combined report covering all five practicals.
- Each folder also has its own `REPORT.md` (e.g. [01-CSRF/REPORT.md](01-CSRF/REPORT.md))
  with the standalone writeup for that practical.
