> **Warning:** early 0.x releases are not meant for production apps yet. The API may have breaking changes between minor versions until 1.0.

# @noctcore/auth-prisma

Prisma 7 user, one-time token, two-factor, membership, invitation, API key and OAuth provider account stores for [`@noctcore/auth`](https://github.com/noctcore/auth), and PostgreSQL session and counter stores for apps without Redis. `prismaStores` returns the `PrismaUserStore` and `PrismaTokenStore`; the other stores are named in the sections below.

1. Copy the `AuthToken` model from `node_modules/@noctcore/auth-prisma/prisma/auth.prisma` into your schema and migrate.
2. Hand the stores your client's delegates:

```ts
import { prismaStores } from '@noctcore/auth-prisma';

const { users, tokens } = prismaStores({
  delegate: prisma.user,
  tokenDelegate: prisma.authToken,
  // Only when your columns are named differently:
  fields: { passwordHash: 'password', deletedAt: null },
});
```

- The user model needs an id, a unique email (stored as the core's `email.normalize` policy spells it: by default trimmed, with ASCII letters lowercased, an address with any non-ASCII character refused and internationalised domains in punycode; under the `unicode` policy stored addresses may be non-ASCII, in NFC and lowercase, so the column must hold UTF-8), a boolean `emailVerified` and a nullable password hash. Soft deletion uses a nullable `deletedAt` unless you set it to `null`.
- Give the email column a binary, or at least case- and accent-sensitive, collation, so a lookup matches the address byte for byte: `utf8mb4_bin` on MySQL and MariaDB (whose default `utf8mb4_0900_ai_ci` treats `zoe`, `zoé` and `Zoë` as one value), a `_CS_AS` collation on SQL Server, PostgreSQL's default (deterministic) collation rather than `citext` or a nondeterministic ICU collation. The core already lowercases and normalises addresses, so the database does not need to fold them. The core also treats a row whose stored email differs from the address it asked for as not found, so an insensitive lookup cannot hand one account to several spellings, each with its own lockout and rate-limit keys; but the unique index still follows the collation, so under an insensitive one a sign-up for another spelling is refused as taken while nobody can sign in with it. `userStoreConformance` checks exact lookups ("different spellings must not match").
- `select`, `toUser` and `createData` let the store return your own user type and fill your required columns on sign-up.
- `fields.disabledAt` (off unless named, with `disabledReason` and `disabledBy` beside it) gives the store the disabled state that `auth.accounts.disable` writes: a compare-and-set that keeps the first state. Every flow then refuses a disabled account. Account deletion also needs `fields.disabledRef` (a nullable `disabledRef String?` column, off unless named), which holds the request id that binds each deletion job to its request; without it the store has no `transitionDisabled`.
- `fields.pendingActions` (a nullable `pendingActions String?` column, off unless named) gives the store the actions a user must finish at sign-in (`auth.accounts.requireAction`): the names, sorted and joined by spaces. Each add or removal is a compare-and-set on the value it read, tried again when another write changed it first; one that keeps losing throws. A tombstone clears it.
- `writeWhere` (a Prisma `where`, such as `{ leftOrgAt: null }`) is added through `AND` to the password, verified-mark and email-change writes, so a row that stops matching your condition refuses a new password even when it changed after your hooks ran. To close an account, use the disabled state instead. Reads, login and an email revert are left alone. When it is built, the store refuses a guard whose shape shows it would match every row: an empty object or an `undefined` anywhere in it (except `some: {}` and `none: {}` under a relation), an empty `AND` or `NOT` list, a list with an empty slot, and any condition that matches every row once `OR: []` and `in: []` (no row) are carried through `AND`, `OR`, `NOT`, `not`, `some`, `none`, `is` and `isNot` (such as `{ NOT: { OR: [] } }` or `{ m: { none: { OR: [] } } }`), including `some` and `none` of one condition on one relation. It does not know your model, so a misplaced relation filter or an unknown column fails on the first guarded write instead; see the configuration reference. Each write gets a fresh copy of the guard.
- A taken address on sign-up returns `null`. On PostgreSQL and CockroachDB the insert goes through `createManyAndReturn` with `skipDuplicates`, so a taken address is a skipped insert rather than a failed statement (a failed statement slowed the next query on the pool, which showed in sign-up timing). Everywhere else the store uses `create` and a unique violation (P2002) returns `null`: on MySQL and SQL Server (no `createManyAndReturn`), on SQLite (no `skipDuplicates`), and when `createData` or `select` uses nested writes or relations, which a bulk insert does not take. In the last two cases Prisma refuses the bulk insert in the client, before any statement; the store falls back on that first refusal and remembers it, with one warning to the `logger` option when you pass one. Only the `skipDuplicates` path has the timing benefit. A unique violation on an email change returns `'taken'`; guarded writes (an email change included) are single `updateMany` statements; consuming a token is a delete that returns the row; the attempt cap is enforced in the update's `where`.

## Session and counter stores (without Redis)

For a project with PostgreSQL and no Redis, copy the `AuthSession`, `AuthSessionEpoch` and `AuthCounter` models (unchanged: no `@@map` or `@map`), migrate, and hand the stores your client:

```ts
import { deleteExpiredAuthRows, PrismaCounterStore, PrismaSessionStore } from '@noctcore/auth-prisma';

const sessions = new PrismaSessionStore({ client: prisma });
const counters = new PrismaCounterStore({ client: prisma });

// From a scheduled job: expired rows are already invisible; this frees the space.
await deleteExpiredAuthRows(prisma);
```

- PostgreSQL only. The stores write with tagged-template raw SQL (bound parameters only) and name the tables unqualified, so keep them in `public` or on the connection's `search_path`.
- Only the SHA-256 of a session token is stored. A row's life is `validUntil` on the database clock, compared with `now()` on every read, touch and cleanup.
- READ COMMITTED (set explicitly on the one transaction). `create` locks the user's epoch row, writes only a session on the current epoch (the epoch fence) and evicts the oldest live sessions beyond `session.maxPerUser` in the same transaction, returning them so the core reports each eviction once. `touch` is a guarded `UPDATE` on a live row of the current epoch, so nothing expired, deleted or revoked comes back. Epoch rows are kept, so an epoch never lapses, also when the user is deleted: do not delete them with the user.
- A counter increment is one `INSERT ... ON CONFLICT DO UPDATE` that arms the window with the first hit; a row past its end reads as missing. A failed statement rejects, and the core fails closed.
- `deleteExpiredAuthRows` deletes in batches, on the `validUntil` index, only rows past `validUntil` by more than a grace (a minute by default).

When to choose this over Redis, the trade-offs and a benchmark: [Running without Redis](https://noctcore.github.io/auth/build/without-redis/).

## Two-factor store

For the two-factor plugin (`@noctcore/auth/two-factor`), copy the `AuthTwoFactor`, `AuthRecoveryCodes`, `AuthTrustedDevice` and `AuthStepUp` models from the same file, migrate, and hand the store their delegates:

```ts
import { PrismaTwoFactorStore } from '@noctcore/auth-prisma';

const store = new PrismaTwoFactorStore({
  factor: prisma.authTwoFactor,
  recoveryCodes: prisma.authRecoveryCodes,
  trustedDevice: prisma.authTrustedDevice,
  stepUp: prisma.authStepUp,
});
```

- No column holds a secret in the clear: `secret` is what your `SecretCipher` wrote, recovery codes and device tokens are hashes.
- Moving the last accepted TOTP step and confirming an enrollment are single `updateMany` statements with the guard in `where`. A user's recovery codes are one row; a code is spent by an update guarded on the row's `version`.
- Delete a user's factor and recovery codes with the user (or add relations with `onDelete: Cascade`). Expired devices are deleted when the user adds one; sweep expired step-up proofs with `deleteMany({ where: { expiresAt: { lt: new Date() } } })`.

## Membership store

For the membership plugin (`@noctcore/auth/membership`), copy the `AuthMember` and `AuthMemberScope` models, migrate, and hand the store the client and their delegates:

```ts
import { PrismaMembershipStore } from '@noctcore/auth-prisma';

const store = new PrismaMembershipStore({
  client: prisma,
  member: prisma.authMember,
  scope: prisma.authMemberScope,
});
```

- A role change or a removal reads the scope's version, the member and the other admins, then commits a version-guarded update of the scope row and the member write in one `$transaction`. If another write of the scope committed in between, the transaction rolls back and the store decides again on fresh rows, so two admins demoting each other at once leave one admin.
- Write memberships only through the store, or bump `AuthMemberScope.version` in the same transaction as your own write.

## Invitation store

For the invitations plugin (`@noctcore/auth/invitations`), copy the `AuthInvitation` model, migrate, and hand the store the client and its delegate:

```ts
import { PrismaInvitationStore } from '@noctcore/auth-prisma';

const store = new PrismaInvitationStore({ client: prisma, invitation: prisma.authInvitation });
```

- `consume` is one delete by the unique hash that returns the row, so of many concurrent accepts exactly one gets the invitation.
- The unique (scope, email) index keeps one invitation per scope and address; an expired one is deleted and replaced in one `$transaction`.
- Expired rows stay until they are replaced, accepted or revoked. Sweep them with `prisma.authInvitation.deleteMany({ where: { expiresAt: { lte: new Date() } } })` if the table grows.

## API key store

For the API keys plugin (`@noctcore/auth/api-keys`), copy the `AuthApiKey` model, migrate, and hand the store its delegate:

```ts
import { PrismaApiKeyStore } from '@noctcore/auth-prisma';

const store = new PrismaApiKeyStore(prisma.authApiKey);
```

- The row holds the SHA-256 of the secret under the public key id, never the secret.
- `revoke` is one delete guarded on the owner, so of many concurrent revokes exactly one reports the key.
- The last-use write is one update guarded on the old value (null or older than the interval), so concurrent requests write it at most once and never recreate a revoked key.
- Expired rows stay until they are revoked. Sweep them with `prisma.authApiKey.deleteMany({ where: { expiresAt: { lte: new Date() } } })` if the table grows.

## Provider account store

For the OAuth plugin (`@noctcore/auth/oauth`), copy the `AuthProviderAccount` and `AuthProviderAccountOwner` models (including the `issuer` column), migrate, and hand the store its delegates and your client:

```ts
import { PrismaProviderAccountStore } from '@noctcore/auth-prisma';

const providerAccounts = new PrismaProviderAccountStore({
  client: prisma,
  account: prisma.authProviderAccount,
  owner: prisma.authProviderAccountOwner,
});
```

- An account is identified by `(provider, subject)`, and a user holds at most one account of each provider.
- `issuer` is the issuer the provider was configured with when the account was linked; a sign-in after the configuration moved to another issuer is refused.
- An unlink bumps the owner row's `version` in the same transaction, so two unlinks decided on the same rows cannot both commit and an account without a password always keeps one provider.
- When your `AuthToken` has a relation to your user model (`onDelete: Cascade`), copy the `AuthOAuthState` model too and pass `stateStore: new PrismaTokenStore(prisma.authOAuthState)` to `oauth()`. A sign-in's state is stored before anyone is known, under a `userId` no user has, so the foreign key refuses it. The device-code plugin files rows under ids of no user too: give its `store` a table without the relation as well. Sweep the table on `expiresAt` as you do `AuthToken`.
- Access and refresh token columns hold only what your `SecretCipher` wrote, never a token in the clear. Delete both tables' rows with the user (or add relations with `onDelete: Cascade`).

Every store passes the conformance suite from `@noctcore/auth/testing` on PostgreSQL in CI.

A full app with its tests: [`examples/basic`](https://github.com/noctcore/auth/tree/main/examples/basic).
