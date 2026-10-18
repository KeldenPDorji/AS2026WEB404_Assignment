# Practical 4: Command Injection (Requirement 2)

**Create a command-line interface in a web application and implement safeguards
against command injection.**

A "Network Diagnostics" web console. The user types a host and the server runs
`ping` against it, a very common pattern where a web app shells out to the
operating system. In VULNERABLE mode the host is concatenated into a shell
command, so shell metacharacters (`;` `|` `&` `$()` `` ` ``) let an attacker run
**any** command on the server. In SECURE mode the host is validated against a
strict allow-list and the command is run with `execFile` (an argument array, no
shell), so metacharacters are passed as a harmless literal argument.

## Files
- `app.js`: the diagnostics app
  - Browser UI: http://localhost:3000
  - JSON API: http://localhost:3000/api/ping?host=`<host>` (used for curl)

## How to run
From the project root:
```bash
# Vulnerable version:
MODE=vulnerable node 04-Command-Injection/app.js
# Secure version:
MODE=secure node 04-Command-Injection/app.js
```

## The attack (vulnerable mode)
The server runs `ping -c 1 -t 5 <host>` through `/bin/sh`. Appending a second
command runs it too:

```bash
# Normal use
curl -s 'http://localhost:3000/api/ping?host=127.0.0.1'

# Injection: run `id` after the ping (';' is URL-encoded as %3B)
curl -s 'http://localhost:3000/api/ping?host=127.0.0.1%3Bid'

# Read a sensitive file off the server
curl -s 'http://localhost:3000/api/ping?host=127.0.0.1%3Bcat%20/etc/passwd'
```

In vulnerable mode the response contains the ping output **and** the output of
the injected command (`uid=... gid=...`, or the contents of `/etc/passwd`),
which proves arbitrary command execution. Other payloads that also work:
`127.0.0.1 && whoami`, `127.0.0.1 | id`, `$(id)`.

## The same attack, blocked (secure mode)
```bash
curl -s 'http://localhost:3000/api/ping?host=127.0.0.1%3Bid'
```
The response is `"ok": false` with *"not a valid hostname or IP address"*. The
`id` command never runs.

## The defenses (in `app.js`)
1. **Input allow-list.** The host must match `^[a-zA-Z0-9.-]{1,253}$`: a set
   that contains **no** shell metacharacters. `127.0.0.1; id` is rejected before
   anything runs.
2. **No shell.** The command is executed with `execFile('ping', ['-c','1',
   '-t','5', host])`. `execFile` does not spawn `/bin/sh`, so even if a
   metacharacter did get through, it would be handed to `ping` as one literal
   argument instead of being interpreted.
3. **Fixed argument array.** The flags are a constant array; user input only
   ever occupies the final `host` slot, so it can never become a new flag or a
   new command.
4. **Timeout** (`timeout: 7000`) so a diagnostic can't hang the server.

The vulnerable mode uses `exec()` (which runs a shell) with the host
**concatenated** into the command string, which is the root cause of the vulnerability.
