---
'@noctcore/auth': minor
'@noctcore/auth-nestjs': minor
'@noctcore/auth-nextjs': minor
'@noctcore/auth-trpc': minor
---

`checkProduction` reports the "Going to production" items the code can see, `assertProductionReady` refuses an unsafe production start, and the kits run it on boot.

Behaviour change: when `NODE_ENV` is `production`, the NestJS module, the Next.js adapter and the tRPC adapter now run the check at boot and log each finding through the auth's `logger` (`Production check <id>: ...`). Nothing is refused unless you set `productionCheck: true` or `{ accept: [...] }`; `productionCheck: false` turns it off.

Docs: /start/going-to-production/#check-it-at-startup

Each finding has an `id`, a `severity` (`error` or `warning`), a `message` that never contains a secret value and a `docs` link to its row on the page. The checks: secure cookies, `trustedHops` set, CSRF origins present and not local, the secret and previous secrets valid and apart from the CSRF secrets, durable user, session, token and counter stores, a real hasher, a real mailer, the breach check and an audit sink. `assertProductionReady` throws in production on every error-level finding not accepted by id, and returns the findings elsewhere. The in-memory stores, the recording mailer and audit sink and the plain hasher of `@noctcore/auth/testing` now carry the `NOT_FOR_PRODUCTION` marker the store, mailer, hasher and audit checks read; mark your own stand-ins with `markNotForProduction(value, reason)`.
