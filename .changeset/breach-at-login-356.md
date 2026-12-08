---
'@noctcore/auth': minor
---

Opt-in breach check at login (`password.breachCheckAtLogin`), off the response path, with a per-prefix range cache that only this check uses.

With `password.breachCheckAtLogin: true` (it needs `password.breachCheck`), a login that answers with a session or a second-factor challenge runs the same checker again as its last step. A wrong password, an unknown address, or an account the lockout or a hook refuses never reaches it. The check is a background task that first waits for the next macrotask, so it never refuses or slows a sign-in, and even an instant verdict starts its work only after the login has answered. Under a full `background.maxPending` cap it is dropped and logged and that sign-in goes unchecked.

A breached password still signs in. Every such login writes the new `password.breached_at_login` audit event. The first one per stored password hash in a year sets a counter-store marker (a SHA-256 of the user id and the hash stored after any rehash at that login), runs the new `onBreachedPassword` hooks (`{ userId, email, meta }`) and sends the owner the new `password-breached` mail (with `meta`); when the store refuses the marker, the hooks still run and no mail is sent. An outage is logged with the user id, counted under the new `auth_login_breach_check` metric (label `verdict` only) and written as `password.breach_check_unavailable` with the user id and `data.at: 'login'`.

`pwnedPasswords()` gains a cache of range answers per five-character prefix (an hour, at most 256 prefixes, the oldest first, keyed on the prefix alone; an unavailable answer is never kept), read and filled only by a check called with `{ cached: true }`, which the core passes only at login. Write-time checks (sign-up, password change, reset, invitation) ask the API as before and never read it, so the cache cannot make their response time say anything about other accounts. A cached answer at login can be up to `cache.ttlMs` old. New options: `cache: { ttlMs, maxEntries }` or `cache: false`, and `clock`. `BreachChecker` takes an optional second argument (`BreachCheckOptions`); an existing checker that ignores it keeps working. A range body over a million characters is read as `unavailable` (`unparsable-body`).

Behaviour change: a breach checker that throws now fails open on every path, write time included, like an `unavailable` verdict: the password is accepted, counted and audited, and the log line names the error's class, never its message. Before, the error was thrown out of the sign-up, password change, reset or invitation acceptance.

Action needed: an exhaustive `switch` over `AuthMailEvent['type']` needs a `password-breached` case, and one over audit event types a `password.breached_at_login` case. The marker is one counter-store key per breached account and stored password hash, kept for a year (on Postgres, swept by `deleteExpiredAuthRows`).

`Throttle` gains `breachNoticeOnce` for the check at login; it is marked internal, like `windowHit`, `noticeOnce` and `refund`.
