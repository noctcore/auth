---
'@noctcore/auth-prisma': minor
'@noctcore/auth': minor
---

`@noctcore/auth-prisma` adds `PrismaSessionStore` and `PrismaCounterStore`, so a project with PostgreSQL and no Redis can keep sessions and rate-limit counters there.

Action needed: to use them, copy the new `AuthSession`, `AuthSessionEpoch` and `AuthCounter` models from `prisma/auth.prisma` into your schema (new tables only), migrate, and schedule `deleteExpiredAuthRows`. Apps that keep sessions and counters in Redis need nothing.

Docs: /build/without-redis/

Both stores pass the session and counter conformance suites against a real PostgreSQL. Only the SHA-256 of a session token is stored, and every validity check compares a row's `validUntil` with the database's `now()`. `create` runs at READ COMMITTED under a lock on the user's epoch row: it writes nothing for a session on an old epoch (the epoch fence in the same write) and evicts the oldest live sessions beyond `session.maxPerUser`, so racing sign-ins never leave one over the cap. `touch` is a guarded update on a live row of the current epoch, never an upsert. A counter increment arms its window with the first hit in the same statement, every counter row has an end, and a failed statement rejects so the throttle fails closed. `deleteExpiredAuthRows` deletes in batches on the `validUntil` index and never a live row.

In `@noctcore/auth`, `SessionStore.create` now receives `{ maxPerUser }` and may return `{ evicted }`, the sessions it deleted to stay within the cap; the session manager reports them with its own evictions. Stores that return nothing work as before. The `SessionCreateOptions` and `SessionCreateResult` types are exported.
