# @noctcore/auth-prisma

## 0.20.0

Release notes for every `@noctcore/auth*` package in 0.20.0, with the full text of each entry: [v0.20.0](https://github.com/noctcore/auth/releases/tag/v0.20.0).

### Minor Changes

- Delete an account across every store, by support (`auth.accounts.delete`) or by its owner (`auth.accounts.requestDeletion`), with an optional grace period and cancel link. ([#580](https://github.com/noctcore/auth/pull/580), [docs](https://noctcore.github.io/auth/build/account-deletion/))

  **Behaviour change:** accepting an invitation whose inviter no longer exists is refused with `invalid_token` (reason `inviter_deleted`) and the invitation is withdrawn, also with `recheckInviter: false`; with the inviter check on, the reason was `inviter_not_allowed` before. Support's `accounts.disable` and `accounts.enable` now also void a pending deletion's cancel link. `beforeSensitiveAction` hooks can see the new action `account_delete`, and `onSessionsRevoked` hooks the new reason `account-deleted`. On a user store with the disabled state, `validateRequest` and `requireActingSession` now refuse and revoke a session whose user is no longer live (deleted, a tombstone, soft-deleted, or a row removed outside the flows) with `session_expired`, audit reason `deleted_account`, so such sessions are logged out; a plugin call from one answered `user_missing` or acted before. `accounts.disable` answers the new `reason_reserved` (type `DisableResult`, nothing written) for the reasons `deletion` and `deletion_requested`, and `accounts.enable` answers the new `deletion_in_progress` (and writes nothing) for an account an erasure is under way on.

  **Action needed:** a `switch` over `AuthMailEvent['type']` or `AuthEventType` that checks it is exhaustive must handle the new `account-deletion-requested` mail and the `account.deletion_*` and `account.deleted` events. A custom user store needs `deleteUser` and `transitionDisabled(id, from, to)` (a compare-and-set on the disabled reason and request id: `from` is null or the `{ reason, ref }` of the state read just before, type `DisabledFrom`), a custom membership store `listByUser` and a custom invitation store `deleteByEmail` before your app calls the new deletion flows (they throw `AuthConfigError` without them, and write nothing). Two new user store methods are optional: `findAccountState`, one read that validation uses in place of `findById` and `findDisabled` side by side, and `deleteUserProblem`, which lets the flows refuse a store that cannot delete the way asked before anything is written. A tombstone's `deleteUser` options now carry `deletedAt` (from the auth clock): store it. Because a null from `findById` or `findAccountState` now revokes the session that asked, serve both from the primary, never from a lagging replica or a cache. `transitionDisabled` from reason `''` must also match a row whose reason column is NULL (it reads as `''`), and `from.ref` null a row with no request id; `userStoreConformance` checks it when you pass `disableWithoutReason`. An app that used `deletion` or `deletion_requested` as its own `accounts.disable` reason must rename it: `disable` now answers `reason_reserved` for them and writes nothing, and an account closed with reason `deletion` before upgrading reads as an erasure under way: `accounts.enable` answers `deletion_in_progress` and writes nothing, with or without the request id column below. With the column mapped, `accounts.delete` finishes it; without it, `accounts.delete` throws `AuthConfigError` naming the setting, so map the column first, or change the reason in your database and call `enable`. A job your app builds itself must carry `requestId` (required): after a failed deletion with no grace period, use `AccountStepError.requestId`; a job without a `requestId` string throws `AuthConfigError`. Account deletion needs one new nullable text column on the user table, the request id that binds each deletion job to its request: on Prisma add `disabledRef String?` to the user model, migrate, and name it in `fields.disabledRef` (off unless named); on Drizzle spread the new `authDeletionColumns()` (the `disabled_ref` column) into the user table, generate and run the migration, and map `columns.disabledRef` (off unless mapped; `authDisabledColumns()` is unchanged). Until the column is mapped the store never reads or writes it, sign-in, validation and the disabled state work as before, and the deletion calls throw `AuthConfigError` naming the setting to add. A custom user store adds the column too: store the `ref` that `disableAccount` and `transitionDisabled` write on `DisabledAccount`, return it from `findDisabled` and `findAccountState`, clear it with the state, and match `transitionDisabled` on reason and ref. Rows closed before the upgrade keep a NULL ref and still match. The Redis stores need nothing new.

- `auth.oauth.refreshProviderTokens` refreshes a linked provider's tokens one call at a time per account, and stores a rotated refresh token before it answers. ([#588](https://github.com/noctcore/auth/pull/588), [docs](https://noctcore.github.io/auth/build/oidc/#refreshing-provider-tokens))

  **Behaviour change:** an empty refresh token is read as none, whether a provider sends it now or an earlier version kept it, so `providerTokens` answers `refreshToken: null` for it instead of an empty string.

  **Action needed:** a `switch` or a map over `AuthErrorCode` that checks it is exhaustive (a `ResultMessages` map too) must handle the new code `oauth_reconnect_required`.

- Export the auth data held for an account, for an access request: `auth.accounts.exportData` (support) and `auth.accounts.exportOwnData` (the owner), with secrets left out by construction. ([#595](https://github.com/noctcore/auth/pull/595), [docs](https://noctcore.github.io/auth/build/account-deletion/#access-requests))

  **Action needed:** a `switch` over `AuthEventType` that checks it is exhaustive must handle the new `account.exported` and `account.export_refused` events, and one over `Door` the new `account-export` door. A custom two-factor store needs the new optional `listTrustedDevices`, and a custom invitation store the new optional `listByInviter` and `listByEmail`, before your app exports an account with those plugins installed: the export throws `AuthConfigError` naming the method without them. To export the audit trail, give your `AuditSink` the new optional `forUser`.

- `auth.accounts.requireAction` makes a user finish an action before the app opens for them (a forced password change, a verified address, your terms), confining their sessions instead of ending them. ([#594](https://github.com/noctcore/auth/pull/594), [docs](https://noctcore.github.io/auth/build/required-actions/))

  **Behaviour change:** nothing changes for an app whose user store keeps no pending actions, except that a `sessionStanding` hook may now return only `twoFactor` (validation sets `pendingActions` itself, from the store, last), and the messages bundle grew from 16379 to 16904 bytes minified (its budget is raised from 16384 to 17408 bytes). With the actions mapped, a session whose account owes one is refused with `action_required` by every adapter route that needs a session and is not marked for it, and by every flow that acts for the user, the invitations and membership plugins included (they answered `session_expired` for every refusal of their session check and now pass `action_required` on). A public route not marked for it (a Nest `@Public()` route, a tRPC public procedure, a Next.js `session: 'optional'` entry) is not refused, since it answers visitors too, but it gets no session there: this is a choice of the adapters, the same in all three, so a page that renders for visitors still renders, and its handler is never handed the confined session. A tRPC procedure with no access rule (a bare `t.procedure`, or one built only on `csrf`) is none of these and still sees the raw `ctx.auth.session`; `assertProceduresGuarded` refuses such a procedure. `IssuedSession` gains `pendingActions`, so code that builds one by hand must add it.

  **Action needed:** a `switch` or a map over `AuthErrorCode` that checks it is exhaustive (a `ResultMessages` map too), or over the Next.js adapter's `RefusalCode`, must handle the new codes `action_required` and `password_unchanged`. To keep the actions, add a nullable text column to your user table and name it: `fields.pendingActions` (`pendingActions String?`) on Prisma, `columns.pendingActions` with `authPendingActionsColumns()` on Drizzle. Existing rows read as no action.

### Patch Changes

- Every published `@noctcore/auth*` package now ships its `LICENSE` file, and `@noctcore/auth` ships the notices of the code it bundles. ([#581](https://github.com/noctcore/auth/pull/581))

## 0.19.0

Release notes for every `@noctcore/auth*` package in 0.19.0, with the full text of each entry: [v0.19.0](https://github.com/noctcore/auth/releases/tag/v0.19.0).

### Minor Changes

- `oauth({ stateStore })` keeps the states of sign-ins in progress in a token store of their own, so your token table can have a foreign key to your users. ([#569](https://github.com/noctcore/auth/pull/569), [docs](https://noctcore.github.io/auth/build/oidc/#where-the-state-is-kept))

### Patch Changes

- A `logger` given to `PrismaUserStore` that throws or rejects no longer fails the sign-up or ends the process: its error is ignored. ([#576](https://github.com/noctcore/auth/pull/576))

## 0.18.0

Release notes for every `@noctcore/auth*` package in 0.18.0, with the full text of each entry: [v0.18.0](https://github.com/noctcore/auth/releases/tag/v0.18.0).

### Minor Changes

- `auth.accounts.disable`, `enable` and `status` close an account for now and open it again, ending every session, link, code, key and trusted device it holds. ([#544](https://github.com/noctcore/auth/pull/544), [docs](https://noctcore.github.io/auth/build/closing-accounts/))

  **Behaviour change:** `MemoryUserStore` from `@noctcore/auth/testing` now has the disabled state, so with it every sign-in and every validated request makes one more user store read, and a test that counts store calls sees `findDisabled`. `createAuth` refuses a user store that has some but not all of `findDisabled`, `disableAccount` and `enableAccount`, and an `accounts.revealDisabled` that is not `true` or `false`, or is `true` without the disabled state. The invitations plugin's `create`, `list` and `revoke` and `twoFactor.stepUp` now read the session live: a revoked, expired or idle session gets `session_expired` (reason `session_not_live` for invitations, `session_not_active` for `stepUp`) where it used to act.

  **Action needed:** `AuthErrorCode` has a new code, `account_disabled`. A map with an entry for every code (a `Record<AuthErrorCode, string>` of messages or statuses) needs one for it to typecheck.

## 0.17.0

Release notes for every `@noctcore/auth*` package in 0.17.0, with the full text of each entry: [v0.17.0](https://github.com/noctcore/auth/releases/tag/v0.17.0).

### Minor Changes

- Invitations created before 0.6.0 are no longer accepted: the keyed-hash fallback lookup is removed. ([#507](https://github.com/noctcore/auth/pull/507))

  **Behaviour change:** an invitation created before 0.6.0 (stored under an HMAC of the server secret) now answers `invalid_token`, with `unknown_token` in the audit trail, and spends a per-IP hit like any unknown token. An invitation lives at most 30 days from the day it was created, so an app that upgraded to 0.6 on release (2026-11-19) has none left after 2026-12-19. An app still on 0.5.x that upgrades straight to this release loses its pending pre-0.6 invitations at deploy.

  **Action needed:** revoke and invite again for every invitation created before 0.6.0 that is still pending. `previousSecret` no longer covers them: the 0.7.0 notes said it would, and it does not. Invitations created since 0.6.0 are stored as a plain SHA-256 and are not affected.

## 0.16.1

No changes of its own: every `@noctcore/auth*` package is released together. See the [0.16.1 release notes](https://github.com/noctcore/auth/releases/tag/v0.16.1).

## 0.16.0

No changes of its own: every `@noctcore/auth*` package is released together. See the [0.16.0 release notes](https://github.com/noctcore/auth/releases/tag/v0.16.0).

## 0.15.2

No changes of its own: every `@noctcore/auth*` package is released together. See the [0.15.2 release notes](https://github.com/noctcore/auth/releases/tag/v0.15.2).

## 0.15.1

No changes of its own: every `@noctcore/auth*` package is released together. See the [0.15.1 release notes](https://github.com/noctcore/auth/releases/tag/v0.15.1).

## 0.15.0

No changes of its own: every `@noctcore/auth*` package is released together. See the [0.15.0 release notes](https://github.com/noctcore/auth/releases/tag/v0.15.0).

## 0.14.0

Release notes for every `@noctcore/auth*` package in 0.14.0, with the full text of each entry: [v0.14.0](https://github.com/noctcore/auth/releases/tag/v0.14.0).

### Patch Changes

- The package READMEs now describe the OAuth and OIDC, API keys and device-code plugins, every shipped store and the public error codes of the OAuth plugin. ([#346](https://github.com/noctcore/auth/pull/346))

## 0.13.0

Release notes for every `@noctcore/auth*` package in 0.13.0, with the full text of each entry: [v0.13.0](https://github.com/noctcore/auth/releases/tag/v0.13.0).

### Minor Changes

- API keys for bots, scripts and CLIs: the `apiKeys` plugin from `@noctcore/auth/api-keys`, with `PrismaApiKeyStore` in `@noctcore/auth-prisma`. ([#298](https://github.com/noctcore/auth/pull/298), [docs](https://noctcore.github.io/auth/learn/api-keys/))

- Sign-in and account linking through identity providers: a new `@noctcore/auth/oauth` plugin with generic OpenID Connect, and a Prisma store for provider accounts. ([#296](https://github.com/noctcore/auth/pull/296), [docs](https://noctcore.github.io/auth/build/oidc/))

  **Behaviour change:** `UserStore.create` may now be called with `passwordHash: null`, for an account made by a provider sign-in. A user store of your own must accept it when you use the OAuth plugin; the Prisma store already does with a nullable column. `AuthMailEvent` gains the `provider-linked` kind, so a mailer with an exhaustive switch over the kinds needs a case for it. `SecretCipher` now receives a `SecretCipherContext`, which carries the provider, the subject and the field when it seals provider tokens. `revokeAllSessions` on the plugin context, and the core flows that call it, can now throw for the reasons `password-reset`, `email-reverted`, `password-change` and `revoke-all`: when a `secureAccount` hook fails, the error is thrown after every session is revoked. Without a `secureAccount` hook (no OAuth plugin), nothing changes. The core's reset, revert, password change and sign-out everywhere still void their tokens when it throws.

  **Action needed:** to use the plugin with Prisma, copy the `AuthProviderAccount` and `AuthProviderAccountOwner` models (including the `issuer` column) from `@noctcore/auth-prisma/prisma/auth.prisma` and migrate. A provider account store of your own must store `issuer` and implement `unlinkAll`. Apps that do not use the plugin need nothing beyond the new mail case. A provider account store of your own also takes `subject` on `unlink`, and removes nothing when the account is another subject's. A flow or plugin of yours that calls `revokeAllSessions` with one of those four reasons puts every step after it (voiding tokens, an audit row, a mail) in `finally`, so a failing `secureAccount` hook cannot skip a step that keeps an intruder out. An app with an HTTP route around sign-out everywhere, reset, revert or password change handles the thrown error like any store failure.

- `@noctcore/auth-prisma` adds `PrismaSessionStore` and `PrismaCounterStore`, so a project with PostgreSQL and no Redis can keep sessions and rate-limit counters there. ([#293](https://github.com/noctcore/auth/pull/293), [docs](https://noctcore.github.io/auth/build/without-redis/))

  **Action needed:** to use them, copy the new `AuthSession`, `AuthSessionEpoch` and `AuthCounter` models from `prisma/auth.prisma` into your schema (new tables only), migrate, and schedule `deleteExpiredAuthRows`. Apps that keep sessions and counters in Redis need nothing.

- Password reset links, codes and tickets are now bound to the address they were mailed to, and refused once the account has left it. ([#314](https://github.com/noctcore/auth/pull/314), [docs](https://noctcore.github.io/auth/learn/password-reset/))

  **Behaviour change:** a reset link, code or ticket is refused with `invalid_token` (audited on `password.reset_failed` or `password.reset_code_failed` with the reason `address_changed`) once the account names another address than the one it was mailed to, for example when a user changes their email and then opens a reset link they asked for before. Links, codes and tickets issued before this release name no address and are refused too (reason `address_missing`): users who hold one ask for a new reset. They live an hour at most by default (a code 15 minutes, a ticket 10 minutes). A reset also writes the new password only while the stored password hash is still the one it read before spending its link and the stored email is still the address the link was mailed to: when the password was removed or the address moved in between, the reset answers `invalid_token` with the reason `reset_write_refused`, the link is spent and the account's other reset tokens are voided, and the user asks for a new link. When only the hash changed at the same address (a sign-in rehashed it in the same moment), the reset writes once more over the new hash. `changePassword` now writes the same way, over the hash it verified and the address the account had: when an email revert (or another write that removed the password or moved the account) lands while it hashes, the change answers `session_expired` with the reason `write_refused` (it was `user_missing`) and writes a `password.change_failed` row with that reason. When only the hash changed at the same address, the change writes once more only while the current password it was given still verifies against the new hash (a sign-in rehash); a password the owner changed in the meantime stands, and the change is refused.

  **Action needed:** a custom `UserStore` should honour the new optional `email` field of `setPasswordHash` options: write only while the stored email equals it, in the same statement as the `expected` check. A store that ignores it still compiles and works, but loses the guard that stops a reset from setting a password on an account an email revert has just moved back. `PrismaUserStore`, `DrizzleUserStore` and the in-memory store implement it, and the user store conformance suite checks it. Both writes pass back the email exactly as the store returned it, so compare it with the stored value as is: a custom store that normalizes it (trims or lowercases) before comparing, or returns emails in another form than it stores them, refuses every password reset (`reset_write_refused`) and change (`write_refused`) on legacy rows whose email was never normalized, until those rows are normalized.

## 0.12.0

### Patch Changes

- Updated dependencies [[`89fa128`](https://github.com/noctcore/auth/commit/89fa128f0df046574c639a2d70a9abcb0433b86d), [`3a1df44`](https://github.com/noctcore/auth/commit/3a1df44fd412e7a11d394e4f5093308b09757edd)]:
  - @noctcore/auth@0.12.0

## 0.11.0

### Patch Changes

- Updated dependencies [[`d847834`](https://github.com/noctcore/auth/commit/d8478349eb22c328c5598aa97c062e82b4277c9a)]:
  - @noctcore/auth@0.11.0

## 0.10.0

### Minor Changes

- [#213](https://github.com/noctcore/auth/pull/213) [`f82bf2d`](https://github.com/noctcore/auth/commit/f82bf2d61827d0616642aa73b8d8c4bf6a4c0178) Thanks [@Shironex](https://github.com/Shironex)! - New `PrismaUserStoreOptions.writeWhere` (also on `prismaStores`): a Prisma `where`, such as `{ closedAt: null }`, that a row must also match to take a new password hash (`setPasswordHash`), a verified mark (`markEmailVerified`) or an email change (`changeEmail`). It is combined with the store's own conditions through `AND`, in the same UPDATE, so an account your app closed on a column of its own refuses the write even when it was closed after your `beforePasswordReset` hook ran; the flows answer that as a refused write (`invalid_token` from a reset). Reads are unchanged, so login and lookups still find the row. An email revert (the `changeEmail` that also clears the password) is not guarded, since it only takes access away. Left out by default, so nothing changes unless you set it. The store checks the value when it is built and refuses with `AuthConfigError` anything but a plain object, and any guard that would match every row: an empty object anywhere in it (`{}`, `{ closedAt: {} }`), an `undefined` anywhere in it (Prisma reads it as no filter, so `{ orgId: process.env.ORG_ID }` with the variable unset would guard nothing), and an empty `AND` or `NOT` list (Prisma reads those as true). An empty `OR` matches no row, so it is allowed. A guard that matches every row in some other way (a condition every row meets) is not detected. The guard is copied and frozen, and each write gets a fresh copy, so neither the object you passed nor a Prisma extension that changes one call's `where` can change later writes. A column name Prisma does not know only shows at the first guarded write, which throws.
  
  The Prisma user store now rethrows a Prisma client error from `setPasswordHash`, `markEmailVerified`, `changeEmail` or the sign-up insert (`create`) as a `PrismaUserStoreError` without Prisma's message (keeping its `code`), since that message prints the whole call, the new password hash included, and a failed rehash is logged with it. This applies with or without `writeWhere`.
  
  In `@noctcore/auth`, an invitation sign-up (the invitations plugin's `register`) whose verified mark the store refuses now goes on with the account unverified: `afterRegister`, `onAccept` and the session see `emailVerified: false`, as the store holds it. It used to hand them `emailVerified: true` whatever the store answered. A mark that throws (a misspelled `writeWhere` column, an outage) is logged as `Marking an invited address verified failed` and treated the same way, so the membership and the session still follow; it used to fail the request with the invitation already spent.

### Patch Changes

- [#228](https://github.com/noctcore/auth/pull/228) [`0d71b22`](https://github.com/noctcore/auth/commit/0d71b22555244e1ea6338d600136cf49670daf4e) Thanks [@Shironex](https://github.com/Shironex)! - A metrics port that throws no longer throws out of a flow. Every count now goes through a guard that logs `Metrics port failed` with the counter's name, so a password change or reset still sends its "password changed" mail and answers its real outcome, and a background timeout no longer turns into an uncaught exception.
  
  A password reset whose sweep before the write, or whose write itself, throws now writes `password.reset_failed` (reason `write_failed`) before it throws, so the spent link is on the audit trail.
  
  If `changePassword` throws after the write (ending the sessions failed, or the sweep after the write failed twice), the password has changed and the caller's session may already be revoked, with no new session issued. Treat that throw as signed out and send the user to sign in with the new password.
  
  `PrismaUserStore` `writeWhere` now accepts `some: {}` and `none: {}` under a to-many relation (`{ memberships: { some: {} } }`), which narrow the write. It now also refuses `OR: []` inside a `NOT` (`{ NOT: { OR: [] } }` matches every row, also through an `AND` inside the `NOT`) and a list with an empty slot. `every: {}` and `is: {}` stay refused: ask for a related row with `isNot: null`.

- [#230](https://github.com/noctcore/auth/pull/230) [`7d65a69`](https://github.com/noctcore/auth/commit/7d65a69903b38638a6640b7b89b32f65495edde3) Thanks [@Shironex](https://github.com/Shironex)! - A password write that throws may still have committed (the connection dropped after the commit). `resetPassword` and `changePassword` now end every session in that case too, as after any write, before they write `password.reset_failed` or `password.change_failed` (reason `write_failed`) and rethrow. Ending the sessions when the write did not land costs a sign-in; keeping them when it did would keep an intruder in. After such a throw the account may have either password: tell the user to try the new one. If ending the sessions fails too, that failure is logged as `Closing after a password write that threw failed`, and the write's own error is the one thrown.
  
  An async metrics port (`count: async () => ...`, which TypeScript accepts as `Metrics`) that rejects is now caught and logged as `Metrics port failed`, in the flows and in the background timer, instead of becoming an unhandled rejection that ends a Node process by default. A logger that throws while that failure is reported is ignored.
  
  `PrismaUserStore` `writeWhere` now works out from the guard's shape which conditions match no row (`OR: []`, `in: []`) and carries that through `AND`, `OR`, `NOT`, `not`, `some`, `none`, `is` and `isNot`. A condition that then matches every row is refused at boot, such as `{ NOT: { OR: [{ OR: [] }] } }`, `{ NOT: { closedAt: { in: [] } } }`, `{ m: { none: { OR: [] } } }`, `{ p: { isNot: { OR: [] } } }` or `{ closedAt: { notIn: [] } }` (so a block list built from configuration fails boot while it is empty). So are `some` and `none` (or `is` and `isNot`) of one condition on one relation, on one key or split over the direct entries of one `OR`. This is a best-effort extra refusal, not a proof that a guard narrows: some match-all forms still pass, and the configuration reference lists examples. The store does not know the model: a misplaced relation filter or an unknown column still fails on the first guarded write, and a to-one relation filtered without `is` reads as a column, so write `is: { ... }`. Values JSON cannot write (a bigint, a Decimal, bytes, `Prisma.DbNull`) are read without throwing, and the check only ever adds a refusal: it never fails boot on a value it cannot read.
- Updated dependencies [[`0d71b22`](https://github.com/noctcore/auth/commit/0d71b22555244e1ea6338d600136cf49670daf4e), [`f82bf2d`](https://github.com/noctcore/auth/commit/f82bf2d61827d0616642aa73b8d8c4bf6a4c0178), [`64c6862`](https://github.com/noctcore/auth/commit/64c6862747a6802f510c647f3065c9293d0a3414), [`69fcecb`](https://github.com/noctcore/auth/commit/69fcecbe0bb04ff5942b1b63e0bd5e0b9181efb8), [`3f39f17`](https://github.com/noctcore/auth/commit/3f39f176891f4d061e09b401a5beace4297230e7), [`3978bf3`](https://github.com/noctcore/auth/commit/3978bf3469a6e0a025d1142a60378a98a2253c87), [`a37f5b2`](https://github.com/noctcore/auth/commit/a37f5b286d3c32196364f04be61514ec4e1afdcd), [`167d3b9`](https://github.com/noctcore/auth/commit/167d3b95af7309202a6ee3a686f52856ae2b96ab), [`7d65a69`](https://github.com/noctcore/auth/commit/7d65a69903b38638a6640b7b89b32f65495edde3)]:
  - @noctcore/auth@0.10.0

## 0.9.0

### Patch Changes

- Updated dependencies [[`ad9f1eb`](https://github.com/noctcore/auth/commit/ad9f1ebbb190fe3908a8280f7808e9685e9601e3), [`d83c560`](https://github.com/noctcore/auth/commit/d83c5608d7368596f602c1b86bf61a7ef6376181)]:
  - @noctcore/auth@0.9.0

## 0.8.0

### Minor Changes

- [#188](https://github.com/noctcore/auth/pull/188) [`3c61c82`](https://github.com/noctcore/auth/commit/3c61c822485da0e16785498bfe4694eabec3565c) Thanks [@Shironex](https://github.com/Shironex)! - A one-time code check now counts its attempt on the code it read, and a link extend never revives a link that expired meanwhile.
  
  - `TokenStore` has a new optional `incrementAttemptsByHash(purpose, hash, max)`: the capped attempt increment of `incrementAttempts`, on the token with that hash only, null when that token is gone or at the cap. `MemoryTokenStore` and `PrismaTokenStore` (a guarded `update`, no schema change) implement it. A code resent between a check's read and its count used to be charged for the guess at the old code, and the old code answered as if it had been compared; the resent code now keeps every attempt. A store without it still works and counts by user and purpose, as before.
  - `extendExpiry` now takes the time as a fourth argument and refuses a token whose expiry is not after it, in the same update. `MemoryTokenStore` and `PrismaTokenStore` implement it. The consume and put fallback of `extendLink` (for a store without `extendExpiry`) no longer puts back a link that expired between its check and the put.
  - The fallback's two remaining gaps are documented on `TokenStore` and in the store adapter guide: its put replaces a link of the same user and purpose issued in between, and a put that fails after the consume loses the link.
  - `tokenStoreConformance` has three new cases: `extendExpiry` never extends an expired token, and `incrementAttemptsByHash` counts only the token with that hash and never passes the cap under concurrent callers.
  
  **Behaviour change:** a code check whose code was replaced by a resend, or spent by a concurrent winner, before its attempt was counted now answers `consumed` (a guess at a code that no longer exists is never compared), where it answered `mismatch`, `exhausted` or, through the old count, charged the new code. The flows report it with the `consumed` reason (`reset_code_consumed`, `verification_consumed`, `email_change_consumed`), all still `invalid_token`. For store authors: `tokenStoreConformance` now expects `incrementAttemptsByHash` and the `now` argument of `extendExpiry`, so a third-party `TokenStore` fails the new cases until it adds them. Implement both as updates guarded on `(purpose, hash)` (and on `expiresAt` after `now` for the extend) that never insert.

- [#174](https://github.com/noctcore/auth/pull/174) [`10baeb2`](https://github.com/noctcore/auth/commit/10baeb28d39b11343d229c2db371f5df32513791) Thanks [@Shironex](https://github.com/Shironex)! - One-time codes and links no longer lose a race with a concurrent request.
  
  - A submitted code that is expired, exhausted or at its last wrong guess is now removed by the hash that was read (`consume`), not by user and purpose. A code resent between the submit's read and its delete used to be removed with it and then answered `unknown`; it now stays valid.
  - `OneTimeTokens.extendLink` no longer writes a link back with `put`. When the link was spent between the read and the write (two clicks on one revert link, one taking the lockout branch while the other spends it), the spent link used to be stored again with a far future expiry. It now stays spent.
  - `TokenStore` has a new optional `extendExpiry(purpose, hash, expiresAt, now)`: it moves the expiry of the token with that hash only while it still exists and has not expired, in one step, and returns whether it changed one. `MemoryTokenStore` and `PrismaTokenStore` (a guarded `update`, no schema change) implement it. A store without it still works: `extendLink` then consumes the link and puts it back, which never revives a spent link but hides the link for one round trip.
  - `tokenStoreConformance` has three new cases: a consume by the hash of a replaced token leaves the replacement, and `extendExpiry` extends a live token, creates nothing and never brings back a consumed one, also when racing the consume.
  
  Behaviour change for store authors: `tokenStoreConformance` now expects `extendExpiry`, so a third-party `TokenStore` without it fails the two `extendExpiry` cases until it adds one. Implement it as an update guarded on `(purpose, hash)` that never inserts (no upsert). Nothing changes at runtime for such a store beyond the fallback above.

### Patch Changes

- Updated dependencies [[`c35f32e`](https://github.com/noctcore/auth/commit/c35f32e476dd9c01ef54486247ec85c73449ad64), [`c3ef03e`](https://github.com/noctcore/auth/commit/c3ef03e924fdc9ef106868ddd6b0ccebbf49bfe2), [`316c490`](https://github.com/noctcore/auth/commit/316c4903959ebeab9bbea5cfc59254a7801134c2), [`72a2d67`](https://github.com/noctcore/auth/commit/72a2d671ebb6e0b9a75b6c64280a050de377393a), [`3f1c849`](https://github.com/noctcore/auth/commit/3f1c849e570ec2dda7eecbea01aff45c273621f6), [`e7bf0be`](https://github.com/noctcore/auth/commit/e7bf0be9b8f0e1a253edc55077ddc58e233907ed), [`c1569e0`](https://github.com/noctcore/auth/commit/c1569e08b125114b81c4501360badf63ab38892e), [`8b8c847`](https://github.com/noctcore/auth/commit/8b8c8470097a1b5fe7de86d47952f78f790439fe), [`a1cb334`](https://github.com/noctcore/auth/commit/a1cb3349b4216448195f734c51c91793a7200579), [`267a758`](https://github.com/noctcore/auth/commit/267a7589753a4503c2e158c57223e4874babda72), [`3c61c82`](https://github.com/noctcore/auth/commit/3c61c822485da0e16785498bfe4694eabec3565c), [`10baeb2`](https://github.com/noctcore/auth/commit/10baeb28d39b11343d229c2db371f5df32513791), [`4e16b32`](https://github.com/noctcore/auth/commit/4e16b32fe7343be2a7e31c2c870519c29dab79e5), [`78f6e4f`](https://github.com/noctcore/auth/commit/78f6e4f3473689594bd464839c996e4d06afcf75), [`7f7f3a3`](https://github.com/noctcore/auth/commit/7f7f3a39282668a11a5b6bd28b96ed1abaa2025e), [`b907ce5`](https://github.com/noctcore/auth/commit/b907ce5713b7434cba547b9ff004fd174756d324)]:
  - @noctcore/auth@0.8.0

## 0.7.0

### Patch Changes

- Updated dependencies [[`1a9c977`](https://github.com/noctcore/auth/commit/1a9c977b4db46fbb4d8be774dffad7f0cdbc7950)]:
  - @noctcore/auth@0.7.0

## 0.6.0

### Patch Changes

- [#98](https://github.com/noctcore/auth/pull/98) [`1ac8ef2`](https://github.com/noctcore/auth/commit/1ac8ef25814bfed484dd94cd45f55ee107407712) Thanks [@Shironex](https://github.com/Shironex)! - Email normalisation is now configurable with `email.normalize`. The default (`'standard'`) is unchanged and stores byte-identical spellings, so existing data keeps matching.
  
  - `'ascii'`: the same spelling as the default, but an address with a non-ASCII character is answered with the new public code `email_not_ascii` (sign-in still answers `invalid_credentials`, with `email_not_ascii` as the audited reason). The tRPC adapter maps it to `BAD_REQUEST`.
  - `'unicode'`: keeps Unicode addresses. NFC, then lowercase of the domain and the local part (the Greek final sigma folded to the plain one in the local part, so case variants of a Greek address stay one account; a domain keeps a typed final sigma, as IDNA2008 does). Refuses invisible, bidi, control, unassigned and compatibility characters, punycode labels, any part that mixes scripts (the Chinese, Japanese and Korean mixes with Latin are allowed), the dotless i, the IPA Extensions block (U+0250 to U+02AF) and a combining dot above on i or j. So a letter from another script, an invisible character, a compatibility form or one of those Latin letters cannot make a lookalike account. There is no UTS 39 confusables check: an address written wholly in another script, or with another same-script lookalike, is accepted as a different account, and the verification mail to that mailbox is the backstop.
  - A function `(email) => string | null`: your own policy. It must be pure, deterministic and idempotent, and return a single plain address (exactly one `@`, non-empty parts, no whitespace, commas, angle brackets or control characters, at most 254 bytes). `createAuth` runs it over a sample at startup and refuses one that throws, returns something unusable, answers differently twice, is not idempotent or merges different mailboxes; on each call an address whose result is unusable or not a fixed point is refused and logged with the error's class name only.
  
  One resolved normaliser now serves every flow (register, login, password reset, email verification, email change, invitations), every stored address and every counter key. It is exposed as `auth.normalizeEmail(email)` for your own code and as `normalizeEmail` and `parseEmail` on the plugin context; the exported `normalizeEmail` stays the `standard` policy. An unknown policy name fails at startup.
  
  Lookups by address are now exact on the core's side for every policy: a user row whose stored email is not exactly the normalised address asked for counts as not found, so a store behind a case- or accent-insensitive collation cannot reach one account under several spellings with separate lockout and rate-limit keys. `userStoreConformance` gains the case "different spellings must not match", and the plugin context gains `findCredentialByEmail`. A binary or accent-sensitive collation on the email column is recommended (see the auth-prisma README).
  
  Changing the policy on a live database needs a data migration first: rows stored under the old policy no longer match. The package does not migrate data; see the configuration reference.
  
  Upgrade note: because lookups are now exact, a row whose email was written outside the flows (an import, an admin tool, a seed) in a spelling the normaliser would not produce is unreachable, even under the default policy: its owner can no longer sign in, reset or be found by address. Before upgrading, find the rows where the stored email differs from `auth.normalizeEmail(email)` (for the default policy, any row with uppercase letters, surrounding whitespace or a non-ASCII character), then rewrite them or merge duplicates.

- [#113](https://github.com/noctcore/auth/pull/113) [`e30dfba`](https://github.com/noctcore/auth/commit/e30dfbab3fb5af0f344ec3e70619a9517c8b20c6) Thanks [@Shironex](https://github.com/Shironex)! - Invitations now survive a rotation of the server secret, and can opt into accepting without a session.
  
  - Invitation tokens are stored as a plain SHA-256 instead of an HMAC under a key derived from `secret`, like the reset and verification links (the token is 256 random bits, so a leaked table still holds no usable link). Rotating `secret` no longer voids pending invitations. Invitations created before this release are still found under their old hash until they expire (30 days at most), but a rotation still voids those. No migration is needed; the `AuthInvitation` model is unchanged (only its comment in `auth.prisma` is updated).
  - New option `acceptWithoutSession` (default `false`): `accept` then also takes `session: null`, and the token joins the account that holds the invited address. That address must be verified (an unverified account is refused and nothing is spent), the inviter is checked again, and no session is issued, so nobody is signed in by the link and no second factor is skipped. With the option off, `session: null` is refused with `forbidden` before the token is looked up. Anything but `true` or `false` is refused at startup. The accepted audit row carries `withoutSession: true`.
  - Rolling back: invitations created on this release are stored under the new hash, which 0.5 does not look up, so after a rollback to 0.5 they answer `invalid_token` and must be revoked and sent again. Invitations created on 0.5 keep working in both directions.
  - The docs now cover moving an account from one scope to another through an invitation: accepting into an account that belongs elsewhere is allowed, and `onAccept` decides whether it adds a seat or moves the account.
- Updated dependencies [[`5ef423f`](https://github.com/noctcore/auth/commit/5ef423f29ac787f97ec06e60e4bbefb672907732), [`89932e2`](https://github.com/noctcore/auth/commit/89932e2e1ee9c903e19db79643a58352263124d8), [`a78835e`](https://github.com/noctcore/auth/commit/a78835e018c59fb82863bcea122cf7d6fb4f6c82), [`1ac8ef2`](https://github.com/noctcore/auth/commit/1ac8ef25814bfed484dd94cd45f55ee107407712), [`bb44bef`](https://github.com/noctcore/auth/commit/bb44bef7700c67859180c2ab2290176daecc024a), [`8dd0bda`](https://github.com/noctcore/auth/commit/8dd0bda06892aa9ecab3ec4f69ee5e7158354cc5), [`e30dfba`](https://github.com/noctcore/auth/commit/e30dfbab3fb5af0f344ec3e70619a9517c8b20c6), [`c2a26b4`](https://github.com/noctcore/auth/commit/c2a26b4af8954f9662bf72ed7ffaed15bbad1f53), [`d66c19f`](https://github.com/noctcore/auth/commit/d66c19fd9445ec8879776e569f63f729e1d2d25f), [`0713d60`](https://github.com/noctcore/auth/commit/0713d60d21052e2d24c9ddd23a59225ec5e5a80e), [`67f1b27`](https://github.com/noctcore/auth/commit/67f1b273529f8612b9addd5ad8fa9f9210c75dd0), [`6e59447`](https://github.com/noctcore/auth/commit/6e59447af177ef851779d051b92044d5866e0d2b), [`6220dfe`](https://github.com/noctcore/auth/commit/6220dfe270fc94dd4f42fd25d52996f690458d93), [`c181c9a`](https://github.com/noctcore/auth/commit/c181c9a7ab5d1c80ab47adcaac5cbcabb1617c89), [`5144b55`](https://github.com/noctcore/auth/commit/5144b55b2e39d1dd82a71c3fdbfbaf184be45046), [`7258600`](https://github.com/noctcore/auth/commit/7258600446e61caaa4b0bcf44d904d4570f62fb1), [`8ca8e82`](https://github.com/noctcore/auth/commit/8ca8e82e4e136d31ccd46048541921ba567fc7bc), [`1c24674`](https://github.com/noctcore/auth/commit/1c246742eea9b734a74b8989c0f83557accb186a), [`324401b`](https://github.com/noctcore/auth/commit/324401b039d245f21b5dd6f9d0595cf4fabecbc6), [`ec705e8`](https://github.com/noctcore/auth/commit/ec705e8715df9d543c2672922de14a0f3547dd8d)]:
  - @noctcore/auth@0.6.0

## 0.5.0

### Minor Changes

- [#63](https://github.com/noctcore/auth/pull/63) [`76717de`](https://github.com/noctcore/auth/commit/76717de578fbd4f83973dcf544acafeb1d5c9dad) Thanks [@Shironex](https://github.com/Shironex)! - Add email change with a revert link: `requestEmailChange`, `confirmEmailChangeCode`, `confirmEmailChangeLink` and `revertEmailChange`.
  
  - A request needs a live session with a credential proof inside `session.freshAuthAge`, then runs the new `beforeEmailChange` hooks. The two-factor plugin uses that hook: with a confirmed factor, the request needs a step-up held by the session or a code in `secondFactor`.
  - An 8-digit code (or, with `emailChange.kind: 'link'` and `urls.confirmEmailChange`, a link) goes to the new address. A taken address, or one held for another account, gets the same answer after the same store calls, and its owner gets an `email-change-in-use` mail instead. A confirm needs a live session of the same account. A pending change dies on a password change or reset and on signing out of other devices or everywhere.
  - A confirmed change voids reset and verification tokens and writes the revert link before it moves the address in one compare-and-set, marks it verified, revokes every session (re-issuing the caller's with the new re-issue via `email-changed`), and mails the old address `email-changed` with a revert link valid for `emailChange.revertTtl` (7 days, the minimum). While that link lives, the old address is held for the account: sign-up on it answers as for a taken address, and so do other accounts' changes to it.
  - A revert restores the old address and removes the password in one write, revokes every session, voids reset, verification and change tokens, keeps second factors (an owner who cannot pass one an intruder enrolled needs support), blocks the lost address for this account for `emailChange.blockAfterRevert` (30 days), and writes `email.change_reverted` with `review: true`. If the old address has an account anyway, it removes the password and sessions, answers `email_in_use`, and locks the account out: no session is issued for it, reset requests send nothing and reset links are refused, until the owner's link (kept alive as long) finishes or support calls the new `auth.clearEmailRevertLockout`, which also voids the revert link and the hold; it never lapses on its own. A revert link refuses once the account no longer names the address the change moved it to. New `auth.isAddressHeld(email)` for an app's own user-creating paths. No new change starts while a revert link lives, and password changes and resets do not void it.
  - New optional `UserStore.changeEmail`, returning `'changed' | 'taken' | 'stale'`, with conformance cases in `userStoreConformance` and an implementation in `MemoryUserStore` and `PrismaUserStore`. The flows need it and `urls.revertEmailChange`, and throw `AuthConfigError` without them. No schema change.
  - New mail events `email-change-confirm`, `email-change-in-use`, `email-changed` and `email-change-reverted`, and new `email.change_*` audit event types. A mailer or audit sink that switches over every type with a `never` check needs cases for them.
  - New doors `email-change-request`, `email-change-address`, `email-change` and `email-change-revert`; new revocation reasons `email-changed` and `email-reverted`; `OneTimeTokens.findLive`, `putKeyed`, `findKeyed` and `extendLink`; the `email.revert_lockout_cleared` audit event type.
  - `resetPassword` now checks the new password against the policy, then runs `beforePasswordReset`, and only then hashes, so a hook's refusal costs no hash. `AuthCore.checkNewPassword` and `hashCheckedPassword` split `hashNewPassword` for flows that run hooks between the two.

- [#71](https://github.com/noctcore/auth/pull/71) [`c09f611`](https://github.com/noctcore/auth/commit/c09f611bc86253f33220e6d6ace54743de5cc1af) Thanks [@Shironex](https://github.com/Shironex)! - Add stores for the invitations plugin: `RedisInvitationStore` in `@noctcore/auth-redis` (keys under `inv:`, each with a TTL at the invitation's expiry, create and consume each one Lua script) and `PrismaInvitationStore` in `@noctcore/auth-prisma`, which needs the new `AuthInvitation` model in `prisma/auth.prisma` and the client, for the transaction that replaces an expired invitation. Both pass `invitationStoreConformance`, including its concurrent consume and create cases, against Redis and PostgreSQL.

- [#64](https://github.com/noctcore/auth/pull/64) [`2ab09b7`](https://github.com/noctcore/auth/commit/2ab09b7b3769e14fbd72259138592df55a8bb3bb) Thanks [@Shironex](https://github.com/Shironex)! - Add stores for the membership plugin: `RedisMembershipStore` in `@noctcore/auth-redis` (one hash per scope under `ms:<scope>`, guarded writes in one Lua script) and `PrismaMembershipStore` in `@noctcore/auth-prisma`, which needs the two new models in `prisma/auth.prisma` (`AuthMember`, `AuthMemberScope`) and the client, for the version-guarded transaction behind every role change and removal. Both pass `membershipStoreConformance`, including its concurrent last-admin cases, against Redis and PostgreSQL.

- [#67](https://github.com/noctcore/auth/pull/67) [`f53c320`](https://github.com/noctcore/auth/commit/f53c320a48e887eba7b295f730cad16df6a1c6c7) Thanks [@Shironex](https://github.com/Shironex)! - `PrismaUserStore` (and `prismaStores`) take an optional `logger`. When Prisma refuses the skipped insert at sign-up (SQLite, a `createData` with nested writes) and the store switches to `create` for good, it warns once through that logger instead of switching silently. The warning carries no error text, because a Prisma validation message prints the whole call, the password hash included.

### Patch Changes

- [#65](https://github.com/noctcore/auth/pull/65) [`e73f7a0`](https://github.com/noctcore/auth/commit/e73f7a0096808eb2fa9f705fe6c32983fb752e08) Thanks [@Shironex](https://github.com/Shironex)! - Sign-up no longer waits on the work that differs between a taken and a new address. The answer waits on the door limit, the password hash and one insert; after that, a taken address's owner lookup, `account-exists` mail and `register.existing` audit event, and a new address's `register.created` audit event, verification token and `verify-email` mail, run in the background. On Postgres and Redis the taken path used to answer a few milliseconds slower, enough for `bun run bench:timing:stores` to tell the paths apart.
  
  On PostgreSQL and CockroachDB, the Prisma user store inserts through `createManyAndReturn` with `skipDuplicates`, so a taken address is a skipped insert instead of a failed statement. On PostgreSQL through `@prisma/adapter-pg`, a failed statement made the next query about 3 ms slower. Everywhere else the store keeps the old insert, where a unique violation answers `null`: on delegates without `createManyAndReturn` (MySQL, SQL Server), and where Prisma refuses the bulk insert with a validation error (SQLite, which has no `skipDuplicates`, and a `createData` or `select` with nested writes or relations). The store falls back on the first refusal and remembers it, so no existing setup breaks.
  
  Behaviour change: `auth.register` resolves before the verification mail is handed to the mailer and before the sign-up audit event is written. A test that reads the mail or the audit trail right after sign-up has to wait for them. A token store that fails while sign-up writes the verification code, or a user store that fails on the owner lookup, no longer fails the request. The error is logged as `Background task failed: verification mail` or `Background task failed: existing address notice`, and the user can ask for another verification mail.
- Updated dependencies [[`fb9f5d8`](https://github.com/noctcore/auth/commit/fb9f5d80dcdc515ff0e09b453c18136adddbd6ca), [`76717de`](https://github.com/noctcore/auth/commit/76717de578fbd4f83973dcf544acafeb1d5c9dad), [`5b79f16`](https://github.com/noctcore/auth/commit/5b79f16f9a597db92131f6684114c9f872cac4f5), [`c09f611`](https://github.com/noctcore/auth/commit/c09f611bc86253f33220e6d6ace54743de5cc1af), [`57440a0`](https://github.com/noctcore/auth/commit/57440a046b8f63cbca56f273ac611a8d6d391ebb), [`2ab09b7`](https://github.com/noctcore/auth/commit/2ab09b7b3769e14fbd72259138592df55a8bb3bb), [`e73f7a0`](https://github.com/noctcore/auth/commit/e73f7a0096808eb2fa9f705fe6c32983fb752e08)]:
  - @noctcore/auth@0.5.0

## 0.4.0

### Minor Changes

- [#59](https://github.com/noctcore/auth/pull/59) [`a78168e`](https://github.com/noctcore/auth/commit/a78168e668f7add8256d44596bd29a6455f61dd1) Thanks [@Shironex](https://github.com/Shironex)! - Add stores for the two-factor plugin: `RedisTwoFactorStore` in `@noctcore/auth-redis` and `PrismaTwoFactorStore` in `@noctcore/auth-prisma`. The Prisma store needs the four new models in `prisma/auth.prisma` (`AuthTwoFactor`, `AuthRecoveryCodes`, `AuthTrustedDevice`, `AuthStepUp`). Both pass `twoFactorStoreConformance`. `redisStores()` is unchanged; construct `RedisTwoFactorStore` yourself.

### Patch Changes

- Updated dependencies [[`a78168e`](https://github.com/noctcore/auth/commit/a78168e668f7add8256d44596bd29a6455f61dd1)]:
  - @noctcore/auth@0.4.0

## 0.3.0

### Patch Changes

- Updated dependencies [[`ceaae4c`](https://github.com/noctcore/auth/commit/ceaae4c11e265c833e34375e829cf34205cb07a5)]:
  - @noctcore/auth@0.3.0

## 0.2.0

### Minor Changes

- [#47](https://github.com/noctcore/auth/pull/47) [`fe2e067`](https://github.com/noctcore/auth/commit/fe2e06730b09f54d2a06ea2d573ebfb977a8f5ae) Thanks [@Shironex](https://github.com/Shironex)! - **Warning:** early 0.x releases are not meant for production apps yet. The API may have breaking changes between minor versions until 1.0.
  
  First release of the packages. `@noctcore/auth` is the framework-free core (sessions, flows, throttling, store interfaces and conformance suite), `@noctcore/auth-redis` and `@noctcore/auth-prisma` are the store adapters, and this release includes the first hardening pass: an attack suite, a coverage gate, and property and mutation tests.

- [#7](https://github.com/noctcore/auth/pull/7) [`59e3c5a`](https://github.com/noctcore/auth/commit/59e3c5a50eef7e063e3d239e1771f945cefcf4d7) Thanks [@Shironex](https://github.com/Shironex)! - Add `PrismaUserStore`, `PrismaTokenStore` and `prismaStores` for Prisma 7, typed against your client's model delegates, with configurable user columns, soft deletion, extra columns and a richer user type. Ships the `AuthToken` model in `prisma/auth.prisma`. Both stores pass the conformance suite on PostgreSQL.

### Patch Changes

- Updated dependencies [[`e61e894`](https://github.com/noctcore/auth/commit/e61e8945482bd23b4e432ced58145e09acdb973f), [`9305ef5`](https://github.com/noctcore/auth/commit/9305ef5548bc3ca5d10b058ece12795bcc44a89d), [`cdeddbf`](https://github.com/noctcore/auth/commit/cdeddbf146dc664734e8f52a49f53bae614529c1), [`f138781`](https://github.com/noctcore/auth/commit/f138781408c66595004a5ae7e3e8ac3fa5de9c90), [`a222dc2`](https://github.com/noctcore/auth/commit/a222dc29c9134b286d8acb16b13b66da249a7ff6), [`7ca4a52`](https://github.com/noctcore/auth/commit/7ca4a522899e5802058de35e8887c9201b91c378), [`fe2e067`](https://github.com/noctcore/auth/commit/fe2e06730b09f54d2a06ea2d573ebfb977a8f5ae)]:
  - @noctcore/auth@0.2.0
