---
'@noctcore/auth': minor
---

Opt-in breach check at login (`password.breachCheckAtLogin`), off the response path, and a per-prefix range cache in `pwnedPasswords()`.

With `password.breachCheckAtLogin: true` (it needs `password.breachCheck`), a login whose password proved correct runs the same checker again, where the correct password is credited: before a second-factor challenge or the session, never for a wrong password, an unknown address, or an account the lockout or a hook refuses. It runs as a background task, so it never refuses or slows a sign-in; under a full `background.maxPending` cap it is dropped and logged and that sign-in goes unchecked. A breached password still signs in, writes the new `password.breached_at_login` audit event and runs the new `onBreachedPassword` hooks (`{ userId, email, meta }`) on every such login, and sends the owner the new `password-breached` mail (with `meta`) once a year at most per stored password hash. Make the user choose a new password from the hook. An outage is logged with the user id, counted under the new `auth_login_breach_check` metric (label `verdict` only) and written as `password.breach_check_unavailable` with the user id and `data.at: 'login'`. The write path keeps its metric, log line and audit row as they were.

`pwnedPasswords()` now keeps each range answer per five-character hash prefix for an hour, at most 256 prefixes (the oldest goes first), keyed on the prefix alone; an unavailable answer is never kept. This applies to the write-time check too, so a password listed less than an hour after its prefix was fetched is reported clean until the entry lapses. New options: `cache: { ttlMs, maxEntries }` or `cache: false`, and `clock`.

Action needed: an exhaustive `switch` over `AuthMailEvent['type']` needs a `password-breached` case, and one over audit event types a `password.breached_at_login` case. The mail's dedupe marker is one counter-store key per breached account and stored password hash, kept for a year (on Postgres, swept by `deleteExpiredAuthRows`).
