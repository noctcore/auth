---
'@noctcore/auth': minor
---

Daily per-IP budgets for failed sign-ins (`login-daily`) and sign-ups (`register-daily`), and a log-only `mode` for every door rule.

Two new doors count one client IP over a day: `login-daily` (failed sign-ins across every account, 100 per 24 h) and `register-daily` (sign-up attempts, 50 per 24 h). They key on the canonical client IP, an IPv6 address by its /64. Only failures spend `login-daily`: each attempt reserves a slot before the password is checked and a correct password hands it back. When enforced, a spent budget answers `invalid_credentials` after the same reads and verify as a wrong password, and refuses before the account's own budgets.

Every door rule now takes `mode`: `'enforce'` refuses, `'log'` refuses nothing and writes one new `rate_limit.logged` audit event per window (counted in the `auth_event` metric). Both daily doors start in `'log'` mode, so upgrading refuses nobody: watch the events, size the limit for your busiest shared address (an office NAT, a carrier's CGNAT), then set `mode: 'enforce'`. `perAddress` gives a known address its own limit on the two daily doors. Every other door keeps enforcing as before.

Each attempt now makes one more counter store call at login and at sign-up.
