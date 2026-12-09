---
'@noctcore/auth': patch
'@noctcore/auth-drizzle': patch
---

Document `search_path` setup for custom PostgreSQL schemas in `@noctcore/auth-drizzle` and update the `urls.verifyEmail` JSDoc on `Referrer-Policy`.

Docs: /build/drizzle/

The `@noctcore/auth-drizzle` README now shows the `node-postgres` and `postgres.js` options for keeping auth tables on a custom schema's `search_path` and notes that `node-postgres` ignores Prisma's `?schema=` URL parameter while `postgres.js` fails to connect with it. The `urls.verifyEmail` JSDoc in `@noctcore/auth` now recommends putting tokens in the fragment with `Referrer-Policy: same-origin` (safe site-wide), or in the path with `Referrer-Policy: no-referrer` on that page only (posting via `fetch`, since site-wide `no-referrer` sends `Origin: null` on plain form posts).
