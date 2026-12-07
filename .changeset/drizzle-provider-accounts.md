---
'@noctcore/auth-drizzle': minor
---

`DrizzleProviderAccountStore` is the provider account store the OAuth plugin needs, on Drizzle ORM and PostgreSQL.

Docs: /build/drizzle/

It keeps the guarantees of the Prisma store: one user per provider subject and one account per provider per user (a primary key and a unique key, with `link` as one `INSERT ... ON CONFLICT DO NOTHING`), the issuer stored with the account, `unlink` with an optional subject, and unlinks of one user taken one at a time under the lock of the user's row in an owner table whose version an unlink bumps when it removed an account, so two unlinks of a user's last two accounts never both succeed. It runs READ COMMITTED whatever the database's default, and passes the store conformance suite on node-postgres and postgres.js. Its two tables, `auth_provider_account` and `auth_provider_account_owner`, come as Drizzle definitions (`authProviderAccounts`, `authProviderAccountOwners`) and as the additive migration `0001_provider_accounts.sql` with a rollback in `migrations/down/`. The migration check protects both tables, and a foreign key to `auth_provider_account` must let its rows go.
