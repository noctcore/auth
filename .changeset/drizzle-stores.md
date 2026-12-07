---
'@noctcore/auth-drizzle': minor
---

The new `@noctcore/auth-drizzle` package brings user and one-time token stores on Drizzle ORM, and PostgreSQL session and counter stores, to projects that use Drizzle instead of Prisma.

Docs: /build/drizzle/

The stores take a Drizzle PostgreSQL database on node-postgres or postgres.js (`drizzle-orm >=0.44.4 <1` as a peer) and pass the full store conformance suite on both drivers against a real PostgreSQL. Your user table stays yours: spread `authUserColumns()` into it, or map an existing table's columns, and the store refuses a map that would put the password hash among the columns it reads for a user. Every credential write is one guarded `UPDATE` checked by the rows it returned, a password rehash is a compare-and-set, sign-up is `INSERT ... ON CONFLICT DO NOTHING` so a taken address never fails a statement, and consuming a token is a `DELETE ... RETURNING`. A failed statement is rethrown with its SQLSTATE only, and an outage with a cause built from the driver error's system fields only: never Drizzle's or the driver's error, which carry the statement's parameters. The user table's email column needs a unique index, and the store checks for it when it is built. The session and counter stores give the same guarantees as the Prisma adapter's Postgres stores (READ COMMITTED with a lock and statement timeout on the one transaction, the epoch fence and the per-user cap under the epoch row lock, the database clock, a cleanup that never deletes a live row). The package ships its tables as Drizzle definitions and as an additive migration with a rollback, and an `auth-drizzle-check-migrations` command that refuses a migration dropping, renaming or retyping a table or column the stores need, or dropping a key or NOT NULL they rely on.
