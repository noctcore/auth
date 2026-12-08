---
'@noctcore/auth': minor
'@noctcore/auth-trpc': minor
---

Per-IP rate limits now count one canonical address, and group IPv6 by a /64 (`throttle.ipv6Prefix`), so respelling an address or rotating inside one network no longer gives a fresh budget.

Behaviour change: per-IP counter keys change spelling, so every per-IP counter (the door limits keyed by IP, the lockout's `perAccountIp`, the plugins' per-IP windows and the tRPC adapter's `rateLimited` for an anonymous caller) starts from zero once on upgrade. Account locks, the permanent tier and every per-account, per-user and per-address counter are keyed as before and carry over unchanged. IPv6 callers inside one /64 now share one per-IP budget, the lockout's `perAccountIp` included: a correct password from one address in a /64 clears that budget for every address in it, so another caller in the same /64 guessing at that account gets its `perAccountIp` slots back; the account-wide `perAccount` budget still bounds that guessing.

Docs: /reference/configuration/#per-ip-keys

Every per-IP key used the client address exactly as written: `::1` and `0:0:0:0:0:0:0:1`, `::ffff:203.0.113.9` and `203.0.113.9`, and every address of one IPv6 /64 (the usual allocation of one home line or server) each got a budget of their own, which opened the doors limited only per IP (register, the reset request, the OAuth callback and the API key window). Password and code guessing stayed bounded by the per-account budgets.

Keys now use the canonical form: IPv4 in dotted decimal, an IPv4-mapped address as the IPv4 address, any other IPv6 address in RFC 5952 form with its zone id dropped and cut to its first `throttle.ipv6Prefix` bits (64 by default, a whole number from 32 to 128, checked at startup). Text that is not an address is keyed on its hash, apart from every address. Audit rows, session records, the session list and `maskIp` keep the full address. `rateLimitIpKey` and `canonicalIp` are exported for an app's own per-IP limits, and `auth.context.throttle.ipKey` applies the configured prefix.
