# @noctcore/auth-drizzle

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
