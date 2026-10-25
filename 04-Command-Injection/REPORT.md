# Practical 4: Command Injection (Requirement 2)

> Create a command-line interface in a web application and implement safeguards
> against command injection.

The app runs in two modes selected by a `MODE` environment variable:
`MODE=vulnerable` (the flaw is present, the attack succeeds) and `MODE=secure`
(the mitigation is in place, the same attack fails while legitimate use still
works).

## The application
A "Network Diagnostics" web console that lets a user ping a host, a common
pattern where a web app shells out to the operating system. A browser UI is at
`/`; a JSON API at `/api/ping?host=<host>` is used for scriptable evidence.

## The vulnerability
In vulnerable mode the host is concatenated into a command string and run through
a shell with `child_process.exec`:

```js
const cmd = `ping -c 1 -t 5 ${host}`;
exec(cmd, ...);        // runs via /bin/sh, so shell metacharacters are interpreted
```

Shell metacharacters (`;` `|` `&` `$()` `` ` ``) therefore let an attacker append
arbitrary commands.

## The attack
```bash
curl 'http://localhost:3000/api/ping?host=127.0.0.1%3Bid'   # host = 127.0.0.1;id
```

The server runs `ping -c 1 -t 5 127.0.0.1; id`, so after the ping the injected
`id` executes and the response includes `uid=501(keldendrac) ...`, which proves
arbitrary command execution on the server. (`&& whoami`, `| id`, and `$(id)` work
equally.)

## The mitigation
Secure mode applies a strict input allow-list and runs the command **without a
shell**, passing the host as a single literal argument:

```js
const VALID_HOST = /^[a-zA-Z0-9.-]{1,253}$/;        // 1. allow-list: no shell metachars
if (!VALID_HOST.test(host)) return reject;
execFile('ping', ['-c','1','-t','5', host], ...);   // 2. no shell; fixed argument array
```

`execFile` does not spawn `/bin/sh`, so even if a metacharacter reached it, the
value would be handed to `ping` as one harmless argument rather than interpreted.

## Result
Run `bash scripts/verify-04-cmdi.sh` from the project root:

- **Vulnerable**: `host=127.0.0.1;id` runs the injected `id`
  (`uid=501(keldendrac)`), i.e. remote command execution.
- **Secure**: the same payload returns `ok=false`, "not a valid hostname or IP
  address" (the `id` never runs); a valid `host=127.0.0.1` returns `ok=true`
  (ping succeeds).

**[PASS]**

![Command injection verification](../screenshots/04-command-injection.png)
