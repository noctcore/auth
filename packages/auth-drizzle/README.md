> **Warning:** early 0.x releases are not meant for production apps yet. The API may have breaking changes between minor versions until 1.0.

# @noctcore/auth-drizzle

[Drizzle ORM](https://orm.drizzle.team/) user and one-time token stores for [`@noctcore/auth`](https://github.com/noctcore/auth), PostgreSQL session and counter stores for apps without Redis, and the OAuth plugin's provider account store. `drizzleStores` returns the `DrizzleUserStore` and `DrizzleTokenStore`. PostgreSQL only, on node-postgres or postgres.js. Drizzle `>=0.44.4 <1` is a peer dependency.

1. Export the library's tables from your schema file and migrate (drizzle-kit picks them up), or copy `node_modules/@noctcore/auth-drizzle/migrations/` into a fresh migrations folder and apply the `.sql` files in order. Copy only into a fresh folder: copying over an existing `drizzle/meta` overwrites the app's own snapshots and journal. The copy includes `meta/` (`_journal.json` and a snapshot per file). Copying `meta/` means the schema file exports every table the latest snapshot holds:

```ts
export {
  authCounters,
  authProviderAccountOwners,
  authProviderAccounts,
  authSessionEpochs,
  authSessions,
  authTokens,
} from '@noctcore/auth-drizzle';
```

An app without OAuth either still exports `authProviderAccounts` and `authProviderAccountOwners`, or deletes `0001_provider_accounts.sql` and `meta/0001_snapshot.json` and removes that tag from `_journal.json`, all three together. The shipped journal lists `0001`, so `migrate()` fails when the SQL was skipped and the entry remains. Leaving a snapshotted table out of the schema makes `drizzle-kit generate` write `DROP TABLE ... CASCADE`: omitting the OAuth tables writes `DROP TABLE "auth_provider_account_owner" CASCADE;` and `DROP TABLE "auth_provider_account" CASCADE;`, and a schema that exports only the app's own table drops all six. `packages/auth-drizzle/tests/drizzle-kit-snapshots.test.ts` proves a schema that exports every table generates nothing, and that omitting the OAuth tables generates those two `DROP TABLE` statements.

```ts
// db/schema.ts
import { pgTable, text } from 'drizzle-orm/pg-core';
import { authUserColumns } from '@noctcore/auth-drizzle';

// All six when meta/ was copied. Without OAuth, leave the two provider
// exports out only together with 0001's SQL, snapshot and journal entry.
export { authCounters, authSessionEpochs, authSessions, authTokens } from '@noctcore/auth-drizzle';
export { authProviderAccountOwners, authProviderAccounts } from '@noctcore/auth-drizzle';

// A new user table: the auth columns next to your own.
export const users = pgTable('users', { ...authUserColumns(), name: text('name') });
```

`authTables` is every table the package owns, the two OAuth tables included. Spreading it is the full export. Exporting the four non-OAuth tables one by one is safe only when `0001` was not copied.

2. Hand the stores your database:

```ts
import {
  DrizzleCounterStore,
  DrizzleSessionStore,
  drizzleStores,
} from '@noctcore/auth-drizzle';

const stores = {
  ...drizzleStores({ db, table: users }),
  sessions: new DrizzleSessionStore({ db }),
  counters: new DrizzleCounterStore({ db }),
};
```

## Your user table

- **Spread `authUserColumns()`** into a new table: `id` (text, a random UUID by default), `email` (unique), `email_verified`, `password_hash` (nullable) and `deleted_at` (nullable, soft deletion).
- **Or map an existing table** and keep its names: `new DrizzleUserStore({ db, table: accounts, columns: { id: accounts.accountId, email: accounts.mail, emailVerified: accounts.confirmed, passwordHash: accounts.digest, deletedAt: null } })`. A key you leave out is the table's column of that key; `deletedAt: null` turns soft deletion off.
- **The email column needs a unique index.** Two sign-ups of one address at once are decided by it: the second `INSERT` conflicts and returns no row. The store reads it from your Drizzle table (`.unique()`, a `unique()` or `uniqueIndex()` on the email alone, or the email as the primary key) and refuses a table without one. If the index exists only in the database (a unique index on `lower(email)` made by hand), set `emailUniqueInDatabase: true`, and pass its name to the migration check with `--user-keys`. The check reads the Drizzle definition, not the database. A key over the email and another column, such as `(tenant, email)`, does not count: every lookup is by the email alone, so one address must belong to one account in the whole table. Neither does a partial unique index (`.where(...)`), which leaves some rows unchecked; never set `emailUniqueInDatabase` for those.
- **The map is checked when the store is built.** Every column must belong to `table`, and the password hash column may not be the id, the email, the verified flag, the soft-delete mark or one of your `select` columns: those are what the store reads for a user, so the hash would reach every caller (your `toUser` included). The hash is read only by the two credential lookups, and `toUser` never sees it.
- `select`, `toUser` and `createData` return your own user type and fill your required columns on sign-up (`createData` is keyed like `db.insert(table).values()`).
- `columns.disabledAt` (off unless mapped; `authDisabledColumns()` adds the three columns) gives the store the disabled state that `auth.accounts.disable` writes: a compare-and-set that keeps the first state. Every flow then refuses a disabled account. Account deletion also needs `columns.disabledRef` (the `disabled_ref` column from `authDeletionColumns()`, the request id that binds each deletion job to its request), off unless mapped; without it the store never touches the column and has no `transitionDisabled`.
- `columns.pendingActions` (the `pending_actions` column from `authPendingActionsColumns()`, off unless mapped) gives the store the actions a user must finish at sign-in (`auth.accounts.requireAction`): the names, sorted and joined by spaces. Each add or removal is one `UPDATE` that merges the name into the column, so concurrent writes never drop each other. A tombstone clears it.
- `writeWhere` (a Drizzle condition, such as `isNull(users.leftOrgAt)`) is added through AND to the password, verified-mark and email-change writes, so a row that stops matching your condition refuses a new password even when it changed after your hooks ran. To close an account, use the disabled state instead. Reads, login and an email revert are left alone.
- Keep the email column on PostgreSQL's default, deterministic collation (not `citext`), so a lookup matches the address byte for byte.

### Columns to leave out of your own selects

A Drizzle `db.select().from(table)`, and a relational query without `columns`, select every column. Name the columns you read, or leave these out (`columns: { passwordHash: false }` in a relational query):

| Table          | Column                          | Holds                                |
| -------------- | ------------------------------- | ------------------------------------ |
| your users     | `password_hash` (or your map's) | the password hash                    |
| `auth_token`   | `hash`                          | a SHA-256 or HMAC of a one-time token |
| `auth_session` | `id`                            | the SHA-256 of the session token     |

## How the guarantees hold

- **Bound parameters only.** The stores use Drizzle's query builder and `sql` template; nothing is built from strings. The repo's lint refuses `sql.raw` (and postgres.js's `unsafe`) with anything but a string literal.
- **No read-then-write.** Sign-up is `INSERT ... ON CONFLICT DO NOTHING RETURNING`: a taken address returns `null` and never fails a statement. Every credential write is one `UPDATE` with its guard in the `WHERE` (live row, the expected hash for a rehash, the expected address), checked by the rows it returned. Consuming a token is a `DELETE ... RETURNING`; the attempt cap is in the `UPDATE`'s `WHERE`.
- **No secrets in errors.** Drizzle's query error prints the statement and its parameters (a new password hash), and postgres.js puts the query and its parameters on the error of every in-flight query, a refused connection included. The stores rethrow every failure as a `DrizzleAuthStoreError`: a refused statement carries only the SQLSTATE `code`, and an outage gets a fresh `cause` with only the driver error's `code`, `errno`, `syscall`, `address` and `port`. The driver's error is never kept.

## Session and counter stores (without Redis)

The same design as `@noctcore/auth-prisma`'s Postgres stores: READ COMMITTED on the one transaction (`create`), bounded by its own `lock_timeout` and `statement_timeout` (`transaction: { lockTimeoutMs, statementTimeoutMs }`, 5000 and 10000 ms by default, and a create whose lock wait timed out is tried once more, since nothing was written, so a create stuck behind the lock can hold a pooled connection for about twice the lock limit: leave the pool room for that; the statement limit must be above the lock limit; each wait and each statement, not the transaction as a whole; a stricter value already in force is kept, and inside your own transaction the previous values are put back after `create`), the epoch fence and the per-user cap under the user's epoch row lock (`FOR UPDATE`), `valid_until` on the database clock compared with `now()` everywhere, a touch that never resurrects, one `INSERT ... ON CONFLICT DO UPDATE` per counter hit, and `deleteExpiredAuthRows(db)` for a scheduled cleanup that repeats the expiry test on the outer `DELETE`. The tables are named unqualified: keep them on the connection's `search_path` (`options: '-c search_path=app'` on `node-postgres`, or `connection: { search_path: 'app' }` on `postgres.js`; `node-postgres` ignores Prisma's `?schema=` URL parameter and `postgres.js` fails to connect with it). See [Tables in a schema of your own](https://noctcore.github.io/auth/build/drizzle/#tables-in-a-schema-of-your-own).

## Provider accounts (OAuth)

`DrizzleProviderAccountStore` is the `ProviderAccountStore` for `@noctcore/auth/oauth`, with the guarantees of `@noctcore/auth-prisma`'s: a provider subject belongs to one user and a user holds one account per provider (the primary key and a unique key, so of concurrent links one gets `true`, and `link` never throws a unique violation), the issuer is stored with the account, `unlink` takes an optional `subject`, and `unlink` with `requireAnother` and `unlinkAll` run one at a time per user, under the lock of the user's row in `auth_provider_account_owner`, whose `version` is bumped by every unlink that removed an account. Of two unlinks of a user's last two accounts at once, one answers `last`. `link`, `unlink` and `unlinkAll` run at READ COMMITTED whatever the database's default. Inside your own transaction (the store given a Drizzle transaction as `db`) its transactions are savepoints and run at your transaction's isolation level, so at REPEATABLE READ or SERIALIZABLE a link or unlink that races another can fail with a serialization error (40001) instead of conflicting. Outside a race, an unlink or `unlinkAll` that removes nothing writes nothing; the owner row is created when an unlink finds an account to remove (also when a concurrent unlink then removes it first), and it stays after the user's last account goes: delete it with the user if you want none left. The rows have no foreign key to your user table: when you delete a user, call `unlinkAll(userId)` on the store you gave the plugin. The tokens columns hold what the app's cipher wrote, and only when the app keeps tokens.

```ts
import { DrizzleProviderAccountStore } from '@noctcore/auth-drizzle';

const providerAccounts = new DrizzleProviderAccountStore({ db });
```

## Migrations

`migrations/0000_auth_tables.sql` creates the token, session and counter tables and `migrations/0001_provider_accounts.sql` the OAuth tables (new tables only, every statement `IF NOT EXISTS`); the files in `migrations/down/` remove them (kept out of `migrations/`, so a runner that applies every `.sql` file there never runs them). `migrations/meta/` is the drizzle-kit journal and the snapshot of each of those files, generated from the package schema, so `drizzle-kit generate` can continue from a copy of the folder into a fresh migrations folder. Copying `meta/` means the schema exports every table in the latest snapshot. An app without OAuth that skips `0001_provider_accounts.sql` also removes that journal entry and deletes `0001_snapshot.json`. A schema that leaves a snapshotted table out makes generate write `DROP TABLE ... CASCADE`. Do not copy `meta/` over an existing `drizzle/meta`: that overwrites the app's own snapshots and journal. A later release only adds. Check your own migrations in CI, to catch one that would break or empty the library's tables by mistake:

```sh
npx auth-drizzle-check-migrations drizzle/ --user-table users
```

The check is not a security boundary against someone who writes a migration on purpose to do harm: whoever writes migrations can already change the database at will. Review migrations as code; the check catches the slips.

It is an allowlist. A statement that names a protected table (anywhere in it, inside `DO` blocks and function bodies too, in any case and under any schema: a library table, one of their keys or indexes, or with `--user-table` your user table, its primary key, its email unique key or its id sequence) is refused unless it is one of these forms:

- `CREATE TABLE` of a library table exactly as the package's migration defines it (as drizzle-kit writes it from the exported tables), of your user table, or of your own table that names a protected one only in `REFERENCES`;
- on a library table, `ALTER TABLE ... ADD [COLUMN] name type [NULL] [DEFAULT constant]` with a built-in type (no `NOT NULL`, generated column, domain, function default or constraint), and a plain `CREATE INDEX` of its columns (not unique, no expression, no `WHERE`);
- on your user table, an `ALTER TABLE` that only adds columns or constraints, any `CREATE INDEX`, a plain `INSERT`, a materialized view, or a view that joins it to another table (a view that reads it alone could be written through);
- on your own tables, anything that names a protected table only to read it or in `REFERENCES`: an `UPDATE`, `DELETE`, `MERGE` or `INSERT`, a policy;
- `COMMENT ON`, `GRANT`, a `SELECT`, and a function (its body is checked statement by statement).

Everything else that names one is refused: a drop, rename, retype, `TRUNCATE`, `UPDATE`, `DELETE`, `MERGE`, `COPY`, any view of a library table, a foreign key or other constraint added to a library table, a rule, a trigger, `REVOKE`, row level security, a dropped or renamed key or index, and any form the list does not know. That includes changes to your own columns of the user table: review such a file and leave it out with `--allow <file>:<sha256>`, where the SHA-256 pins what you reviewed (a file changed since is checked again).

Some statements are refused whether or not they name one:

- a foreign key to `auth_session`, `auth_token` or `auth_counter` without `ON DELETE CASCADE` or `ON DELETE SET NULL`: the library deletes those rows, and a sign-out, a used token or the cleanup would fail. One to `auth_token (purpose, hash)` also needs `ON UPDATE CASCADE` or `SET NULL`, since a new token for the same purpose replaces the hash;
- `DROP SCHEMA`, `DROP EXTENSION`, `DROP TYPE` and the like with `CASCADE`, `DROP OWNED` and `ALTER SCHEMA ... RENAME`, which reach the tables without naming them;
- `ALTER ROLE`, `DATABASE` or `SYSTEM` that sets the `search_path`, which can put other tables in front of the library's;
- anything that names `standard_conforming_strings`, and `setval` on a protected name in a string;
- a `DO` block or function whose body is a single-quoted string, since the check cannot read SQL in a string.

A file stops being read, and is refused, at a `U&"..."` name (not decoded), at a plain string with a backslash before a quote (PostgreSQL ends it elsewhere when `standard_conforming_strings` is off), and at a comment, string or body that never closes. A dollar-quoted body is read as SQL only after `DO` or a function's `AS`; anywhere else it is a string. The check reads names, it does not parse SQL: SQL built at run time (`EXECUTE`), a function defined elsewhere and called here, and changes that name none of the tables (privileges in bulk, a `now()` of your own that shadows the database clock the stores compare with) are not seen.

In a folder with drizzle-kit's `meta/_journal.json`, the command checks exactly the files the journal lists, and a listed file that is missing is an error (exit 2). In a folder without one, it checks every `.sql` file except those under a `down/` folder. A file given by name is always checked. Pass `--user-columns id,email,email_verified,password_hash,deleted_at` (in that order) for a mapped table's names and `--user-keys` for a key under a name of your own; both need `--user-table`, which may carry a schema prefix, and a flag without its value is an error too. `checkMigrationSql(text)` is the same check as a function.

Guide: [Drizzle stores](https://noctcore.github.io/auth/build/drizzle/).

Example app: [`examples/nestjs-drizzle`](https://github.com/noctcore/auth/tree/main/examples/nestjs-drizzle), NestJS on these stores and PostgreSQL only.
