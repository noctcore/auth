---
'@noctcore/auth': minor
---

Daily per-IP budgets for failed sign-ins (`login-daily`) and sign-ups (`register-daily`), enforced by default, and a log-only `mode` for every door rule.

Two new doors count one client IP over a day: `login-daily` (failed sign-ins across every account, 100 per 24 h) and `register-daily` (sign-up attempts, 50 per 24 h). They key on the canonical client IP, an IPv6 address by its /64. Only failures spend `login-daily`: each attempt reserves a slot before the password is checked and a correct password hands it back. A spent budget answers `invalid_credentials` after the same reads and verify as a wrong password, and refuses before the account's own budgets.

Every door rule now takes `mode`: `'enforce'` (the default) refuses, `'log'` refuses nothing and writes a new `rate_limit.logged` audit event instead (counted in the `auth_event` metric). A door's audit row is now written once per window (a refund and a re-cross in the window's final second can write one more). `perAddress` gives a known address its own limit on the two daily doors.

Behaviour change: both daily doors are enforced from this release. Everyone behind one shared address (an office NAT, a school, a mobile carrier's CGNAT, a VPN exit) shares one budget, and once it is spent their sign-ins are answered like a wrong password, correct passwords included, until the window ends. `createAuth` also refuses a key in `throttle.doors` that names no door (a misspelling such as `login_daily` used to be ignored silently, leaving the door at its default), naming the key and listing the doors, and a `login-daily` or `register-daily` window under a minute.

Action needed: if many of your users sign in or sign up from one address, raise `throttle.doors['login-daily'].limit` (and `register-daily`), name the address in `perAddress`, or set `mode: 'log'` and watch the `rate_limit.logged` events before enforcing.

Each client IP (each IPv6 /64) that signs in or signs up keeps one counter per daily door for 24 h, plus a marker once its window fills. A failed sign-in makes one more counter call, a successful one three (the reservation, then a read and a decrement to hand it back), a sign-up one, and the attempt that fills a window one more. On Redis the keys expire on their own (keep `maxmemory-policy noeviction`); on Postgres they are `AuthCounter` (Prisma) or `auth_counter` (Drizzle) rows that stay until `deleteExpiredAuthRows` sweeps them, so schedule it.

`Throttle` gains `windowHit`, `noticeOnce` and `refund`, and the `WindowHit` type, for the core's door limits; they are marked internal, so call `hit` and `peek` from app code.
