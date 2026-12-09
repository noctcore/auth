---
'@noctcore/auth-drizzle': patch
---

Document how to set `search_path` for custom PostgreSQL schemas in the `@noctcore/auth-drizzle` README and update the `urls.verifyEmail` JSDoc on `Referrer-Policy`.

Docs: /build/drizzle/

The `@noctcore/auth-drizzle` README now shows the `node-postgres` and `postgres.js` options for keeping auth tables on a custom schema's `search_path` and notes that neither driver reads Prisma's `?schema=` URL parameter. The `urls.verifyEmail` JSDoc in `@noctcore/auth` now recommends `Referrer-Policy: same-origin` (or `no-referrer` on token pages only) so plain HTML form posts do not send `Origin: null`.
