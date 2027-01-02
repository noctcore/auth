# @noctcore/auth-drizzle

## 0.20.0

Release notes for every `@noctcore/auth*` package in 0.20.0, with the full text of each entry: [v0.20.0](https://github.com/noctcore/auth/releases/tag/v0.20.0).

### Minor Changes

- Delete an account across every store, by support (`auth.accounts.delete`) or by its owner (`auth.accounts.requestDeletion`), with an optional grace period and cancel link. ([#580](https://github.com/noctcore/auth/pull/580), [docs](https://noctcore.github.io/auth/build/account-deletion/))

  **Behaviour change:** accepting an invitation whose inviter no longer exists is refused with `invalid_token` (reason `inviter_deleted`) and the invitation is withdrawn, also with `recheckInviter: false`; with the inviter check on, the reason was `inviter_not_allowed` before. Support's `accounts.disable` and `accounts.enable` now also void a pending deletion's cancel link. `beforeSensitiveAction` hooks can see the new action `account_delete`, and `onSessionsRevoked` hooks the new reason `account-deleted`. On a user store with the disabled state, `validateRequest` and `requireActingSession` now refuse and revoke a session whose user is no longer live (deleted, a tombstone, soft-deleted, or a row removed outside the flows) with `session_expired`, audit reason `deleted_account`, so such sessions are logged out; a plugin call from one answered `user_missing` or acted before. `accounts.disable` answers the new `reason_reserved` (type `DisableResult`, nothing written) for the reasons `deletion` and `deletion_requested`, and `accounts.enable` answers the new `deletion_in_progress` (and writes nothing) for an account an erasure is under way on.

  **Action needed:** a `switch` over `AuthMailEvent['type']` or `AuthEventType` that checks it is exhaustive must handle the new `account-deletion-requested` mail and the `account.deletion_*` and `account.deleted` events. A custom user store needs `deleteUser` and `transitionDisabled(id, from, to)` (a compare-and-set on the disabled reason and request id: `from` is null or the `{ reason, ref }` of the state read just before, type `DisabledFrom`), a custom membership store `listByUser` and a custom invitation store `deleteByEmail` before your app calls the new deletion flows (they throw `AuthConfigError` without them, and write nothing). Two new user store methods are optional: `findAccountState`, one read that validation uses in place of `findById` and `findDisabled` side by side, and `deleteUserProblem`, which lets the flows refuse a store that cannot delete the way asked before anything is written. A tombstone's `deleteUser` options now carry `deletedAt` (from the auth clock): store it. Because a null from `findById` or `findAccountState` now revokes the session that asked, serve both from the primary, never from a lagging replica or a cache. `transitionDisabled` from reason `''` must also match a row whose reason column is NULL (it reads as `''`), and `from.ref` null a row with no request id; `userStoreConformance` checks it when you pass `disableWithoutReason`. An app that used `deletion` or `deletion_requested` as its own `accounts.disable` reason must rename it: `disable` now answers `reason_reserved` for them and writes nothing, and an account closed with reason `deletion` before upgrading reads as an erasure under way: `accounts.enable` answers `deletion_in_progress` and writes nothing, with or without the request id column below. With the column mapped, `accounts.delete` finishes it; without it, `accounts.delete` throws `AuthConfigError` naming the setting, so map the column first, or change the reason in your database and call `enable`. A job your app builds itself must carry `requestId` (required): after a failed deletion with no grace period, use `AccountStepError.requestId`; a job without a `requestId` string throws `AuthConfigError`. Account deletion needs one new nullable text column on the user table, the request id that binds each deletion job to its request: on Prisma add `disabledRef String?` to the user model, migrate, and name it in `fields.disabledRef` (off unless named); on Drizzle spread the new `authDeletionColumns()` (the `disabled_ref` column) into the user table, generate and run the migration, and map `columns.disabledRef` (off unless mapped; `authDisabledColumns()` is unchanged). Until the column is mapped the store never reads or writes it, sign-in, validation and the disabled state work as before, and the deletion calls throw `AuthConfigError` naming the setting to add. A custom user store adds the column too: store the `ref` that `disableAccount` and `transitionDisabled` write on `DisabledAccount`, return it from `findDisabled` and `findAccountState`, clear it with the state, and match `transitionDisabled` on reason and ref. Rows closed before the upgrade keep a NULL ref and still match. The Redis stores need nothing new.

- `auth.oauth.refreshProviderTokens` refreshes a linked provider's tokens one call at a time per account, and stores a rotated refresh token before it answers. ([#588](https://github.com/noctcore/auth/pull/588), [docs](https://noctcore.github.io/auth/build/oidc/#refreshing-provider-tokens))

  **Behaviour change:** an empty refresh token is read as none, whether a provider sends it now or an earlier version kept it, so `providerTokens` answers `refreshToken: null` for it instead of an empty string.

  **Action needed:** a `switch` or a map over `AuthErrorCode` that checks it is exhaustive (a `ResultMessages` map too) must handle the new code `oauth_reconnect_required`.

- `auth.accounts.requireAction` makes a user finish an action before the app opens for them (a forced password change, a verified address, your terms), confining their sessions instead of ending them. ([#594](https://github.com/noctcore/auth/pull/594), [docs](https://noctcore.github.io/auth/build/required-actions/))

  **Behaviour change:** nothing changes for an app whose user store keeps no pending actions, except that a `sessionStanding` hook may now return only `twoFactor` (validation sets `pendingActions` itself, from the store, last), and the messages bundle grew from 16379 to 16904 bytes minified (its budget is raised from 16384 to 17408 bytes). With the actions mapped, a session whose account owes one is refused with `action_required` by every adapter route that needs a session and is not marked for it, and by every flow that acts for the user, the invitations and membership plugins included (they answered `session_expired` for every refusal of their session check and now pass `action_required` on). A public route not marked for it (a Nest `@Public()` route, a tRPC public procedure, a Next.js `session: 'optional'` entry) is not refused, since it answers visitors too, but it gets no session there: this is a choice of the adapters, the same in all three, so a page that renders for visitors still renders, and its handler is never handed the confined session. A tRPC procedure with no access rule (a bare `t.procedure`, or one built only on `csrf`) is none of these and still sees the raw `ctx.auth.session`; `assertProceduresGuarded` refuses such a procedure. `IssuedSession` gains `pendingActions`, so code that builds one by hand must add it.

  **Action needed:** a `switch` or a map over `AuthErrorCode` that checks it is exhaustive (a `ResultMessages` map too), or over the Next.js adapter's `RefusalCode`, must handle the new codes `action_required` and `password_unchanged`. To keep the actions, add a nullable text column to your user table and name it: `fields.pendingActions` (`pendingActions String?`) on Prisma, `columns.pendingActions` with `authPendingActionsColumns()` on Drizzle. Existing rows read as no action.

### Patch Changes

- Every published `@noctcore/auth*` package now ships its `LICENSE` file, and `@noctcore/auth` ships the notices of the code it bundles. ([#581](https://github.com/noctcore/auth/pull/581))

## 0.19.0

No changes of its own: every `@noctcore/auth*` package is released together. See the [0.19.0 release notes](https://github.com/noctcore/auth/releases/tag/v0.19.0).

## 0.18.0

Release notes for every `@noctcore/auth*` package in 0.18.0, with the full text of each entry: [v0.18.0](https://github.com/noctcore/auth/releases/tag/v0.18.0).

### Minor Changes

- `auth.accounts.disable`, `enable` and `status` close an account for now and open it again, ending every session, link, code, key and trusted device it holds. ([#544](https://github.com/noctcore/auth/pull/544), [docs](https://noctcore.github.io/auth/build/closing-accounts/))

  **Behaviour change:** `MemoryUserStore` from `@noctcore/auth/testing` now has the disabled state, so with it every sign-in and every validated request makes one more user store read, and a test that counts store calls sees `findDisabled`. `createAuth` refuses a user store that has some but not all of `findDisabled`, `disableAccount` and `enableAccount`, and an `accounts.revealDisabled` that is not `true` or `false`, or is `true` without the disabled state. The invitations plugin's `create`, `list` and `revoke` and `twoFactor.stepUp` now read the session live: a revoked, expired or idle session gets `session_expired` (reason `session_not_live` for invitations, `session_not_active` for `stepUp`) where it used to act.

  **Action needed:** `AuthErrorCode` has a new code, `account_disabled`. A map with an entry for every code (a `Record<AuthErrorCode, string>` of messages or statuses) needs one for it to typecheck.

## 0.17.0

Release notes for every `@noctcore/auth*` package in 0.17.0, with the full text of each entry: [v0.17.0](https://github.com/noctcore/auth/releases/tag/v0.17.0).

### Minor Changes

- `@noctcore/auth-drizzle` ships drizzle-kit snapshots in `migrations/meta`, so a copied migrations folder is one `drizzle-kit generate` can continue from. ([#522](https://github.com/noctcore/auth/pull/522), [docs](https://noctcore.github.io/auth/build/drizzle/))

## 0.16.1

No changes of its own: every `@noctcore/auth*` package is released together. See the [0.16.1 release notes](https://github.com/noctcore/auth/releases/tag/v0.16.1).

## 0.16.0

Release notes for every `@noctcore/auth*` package in 0.16.0, with the full text of each entry: [v0.16.0](https://github.com/noctcore/auth/releases/tag/v0.16.0).

### Patch Changes

- Document `search_path` setup for custom PostgreSQL schemas in `@noctcore/auth-drizzle` and update the `urls.verifyEmail` JSDoc on `Referrer-Policy`. ([#478](https://github.com/noctcore/auth/pull/478), [docs](https://noctcore.github.io/auth/build/drizzle/))

## 0.15.2

Release notes for every `@noctcore/auth*` package in 0.15.2, with the full text of each entry: [v0.15.2](https://github.com/noctcore/auth/releases/tag/v0.15.2).

### Patch Changes

- The package READMEs link the NestJS kit at its new path, `examples/nestjs-drizzle`, where `examples/nestjs` no longer exists. ([#455](https://github.com/noctcore/auth/pull/455), [docs](https://noctcore.github.io/auth/build/nestjs/))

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

- `DrizzleProviderAccountStore` is the provider account store the OAuth plugin needs, on Drizzle ORM and PostgreSQL. ([#321](https://github.com/noctcore/auth/pull/321), [docs](https://noctcore.github.io/auth/build/drizzle/))

- The new `@noctcore/auth-drizzle` package brings user and one-time token stores on Drizzle ORM, and PostgreSQL session and counter stores, to projects that use Drizzle instead of Prisma. ([#304](https://github.com/noctcore/auth/pull/304), [docs](https://noctcore.github.io/auth/build/drizzle/))

- Password reset links, codes and tickets are now bound to the address they were mailed to, and refused once the account has left it. ([#314](https://github.com/noctcore/auth/pull/314), [docs](https://noctcore.github.io/auth/learn/password-reset/))

  **Behaviour change:** a reset link, code or ticket is refused with `invalid_token` (audited on `password.reset_failed` or `password.reset_code_failed` with the reason `address_changed`) once the account names another address than the one it was mailed to, for example when a user changes their email and then opens a reset link they asked for before. Links, codes and tickets issued before this release name no address and are refused too (reason `address_missing`): users who hold one ask for a new reset. They live an hour at most by default (a code 15 minutes, a ticket 10 minutes). A reset also writes the new password only while the stored password hash is still the one it read before spending its link and the stored email is still the address the link was mailed to: when the password was removed or the address moved in between, the reset answers `invalid_token` with the reason `reset_write_refused`, the link is spent and the account's other reset tokens are voided, and the user asks for a new link. When only the hash changed at the same address (a sign-in rehashed it in the same moment), the reset writes once more over the new hash. `changePassword` now writes the same way, over the hash it verified and the address the account had: when an email revert (or another write that removed the password or moved the account) lands while it hashes, the change answers `session_expired` with the reason `write_refused` (it was `user_missing`) and writes a `password.change_failed` row with that reason. When only the hash changed at the same address, the change writes once more only while the current password it was given still verifies against the new hash (a sign-in rehash); a password the owner changed in the meantime stands, and the change is refused.

  **Action needed:** a custom `UserStore` should honour the new optional `email` field of `setPasswordHash` options: write only while the stored email equals it, in the same statement as the `expected` check. A store that ignores it still compiles and works, but loses the guard that stops a reset from setting a password on an account an email revert has just moved back. `PrismaUserStore`, `DrizzleUserStore` and the in-memory store implement it, and the user store conformance suite checks it. Both writes pass back the email exactly as the store returned it, so compare it with the stored value as is: a custom store that normalizes it (trims or lowercases) before comparing, or returns emails in another form than it stores them, refuses every password reset (`reset_write_refused`) and change (`write_refused`) on legacy rows whose email was never normalized, until those rows are normalized.
