---
'@noctcore/auth-prisma': minor
'@noctcore/auth': minor
---

`@noctcore/auth-prisma` adds `PrismaSessionStore` and `PrismaCounterStore`, so a project with PostgreSQL and no Redis can keep sessions and rate-limit counters there.

Action needed: to use them, copy the new `AuthSession`, `AuthSessionEpoch` and `AuthCounter` models from `prisma/auth.prisma` into your schema (new tables only), migrate, and schedule `deleteExpiredAuthRows`. Apps that keep sessions and counters in Redis need nothing.

Docs: /build/without-redis/

Both stores pass the session and counter conformance suites against a real PostgreSQL. Only the SHA-256 of a session token is stored, and every validity check compares a row's `validUntil` with the database's `now()`. `create` runs at READ COMMITTED under a lock on the user's epoch row: it writes nothing for a session on an old epoch (the epoch fence in the same write) and evicts the oldest live sessions beyond `session.maxPerUser`, so racing sign-ins never leave one over the cap. `touch` is a guarded update on a live row of the current epoch, never an upsert. A counter increment arms its window with the first hit in the same statement, every counter row has an end, and a failed statement rejects so the throttle fails closed. `deleteExpiredAuthRows` deletes in batches on the `validUntil` index and never a live row: its expiry test is on each `DELETE` itself, so a counter a concurrent increment restarted while the cleanup waited for its row is kept.

In `@noctcore/auth`, `SessionStore.create` now receives `{ maxPerUser }` and may return `{ evicted, fenced? }`: the sessions it deleted to stay within the cap, and whether it wrote nothing because the epoch moved. The session manager reports those evictions with its own, also on a sign-in the epoch fence then refuses (the `epoch_fence` mint result now carries `evicted`, and `onSessionsRevoked` hears of them with reason `evicted`). The `adoptLegacySessions` wrapper passes the options and the answer through. Stores that return nothing work as before. The `SessionCreateOptions` and `SessionCreateResult` types are exported.
