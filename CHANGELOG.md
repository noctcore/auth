# Changelog

<!-- Generated from changelog/releases.json by harness release-notes. Edit the changesets, not this file. -->

Every `@noctcore/auth*` package shares one version, so one section covers all of them. The same notes are on the [docs site](https://noctcore.github.io/auth/changelog/) and in the GitHub release of each version.

> [!WARNING]
> Early 0.x releases are not meant for production apps yet. The API may have breaking changes before 1.0.

## 0.20.0 (2027-01-02)

### Behaviour changes and actions needed

- `@noctcore/auth`, `@noctcore/auth-drizzle`, `@noctcore/auth-prisma`, `@noctcore/auth-redis`: Delete an account across every store, by support (`auth.accounts.delete`) or by its owner (`auth.accounts.requestDeletion`), with an optional grace period and cancel link. ([#580](https://github.com/noctcore/auth/pull/580), [docs](https://noctcore.github.io/auth/build/account-deletion/))

  **Behaviour change:** accepting an invitation whose inviter no longer exists is refused with `invalid_token` (reason `inviter_deleted`) and the invitation is withdrawn, also with `recheckInviter: false`; with the inviter check on, the reason was `inviter_not_allowed` before. Support's `accounts.disable` and `accounts.enable` now also void a pending deletion's cancel link. `beforeSensitiveAction` hooks can see the new action `account_delete`, and `onSessionsRevoked` hooks the new reason `account-deleted`. On a user store with the disabled state, `validateRequest` and `requireActingSession` now refuse and revoke a session whose user is no longer live (deleted, a tombstone, soft-deleted, or a row removed outside the flows) with `session_expired`, audit reason `deleted_account`, so such sessions are logged out; a plugin call from one answered `user_missing` or acted before. `accounts.disable` answers the new `reason_reserved` (type `DisableResult`, nothing written) for the reasons `deletion` and `deletion_requested`, and `accounts.enable` answers the new `deletion_in_progress` (and writes nothing) for an account an erasure is under way on.

  **Action needed:** a `switch` over `AuthMailEvent['type']` or `AuthEventType` that checks it is exhaustive must handle the new `account-deletion-requested` mail and the `account.deletion_*` and `account.deleted` events. A custom user store needs `deleteUser` and `transitionDisabled(id, from, to)` (a compare-and-set on the disabled reason and request id: `from` is null or the `{ reason, ref }` of the state read just before, type `DisabledFrom`), a custom membership store `listByUser` and a custom invitation store `deleteByEmail` before your app calls the new deletion flows (they throw `AuthConfigError` without them, and write nothing). Two new user store methods are optional: `findAccountState`, one read that validation uses in place of `findById` and `findDisabled` side by side, and `deleteUserProblem`, which lets the flows refuse a store that cannot delete the way asked before anything is written. A tombstone's `deleteUser` options now carry `deletedAt` (from the auth clock): store it. Because a null from `findById` or `findAccountState` now revokes the session that asked, serve both from the primary, never from a lagging replica or a cache. `transitionDisabled` from reason `''` must also match a row whose reason column is NULL (it reads as `''`), and `from.ref` null a row with no request id; `userStoreConformance` checks it when you pass `disableWithoutReason`. An app that used `deletion` or `deletion_requested` as its own `accounts.disable` reason must rename it: `disable` now answers `reason_reserved` for them and writes nothing, and an account closed with reason `deletion` before upgrading reads as an erasure under way: `accounts.enable` answers `deletion_in_progress` and writes nothing, with or without the request id column below. With the column mapped, `accounts.delete` finishes it; without it, `accounts.delete` throws `AuthConfigError` naming the setting, so map the column first, or change the reason in your database and call `enable`. A job your app builds itself must carry `requestId` (required): after a failed deletion with no grace period, use `AccountStepError.requestId`; a job without a `requestId` string throws `AuthConfigError`. Account deletion needs one new nullable text column on the user table, the request id that binds each deletion job to its request: on Prisma add `disabledRef String?` to the user model, migrate, and name it in `fields.disabledRef` (off unless named); on Drizzle spread the new `authDeletionColumns()` (the `disabled_ref` column) into the user table, generate and run the migration, and map `columns.disabledRef` (off unless mapped; `authDisabledColumns()` is unchanged). Until the column is mapped the store never reads or writes it, sign-in, validation and the disabled state work as before, and the deletion calls throw `AuthConfigError` naming the setting to add. A custom user store adds the column too: store the `ref` that `disableAccount` and `transitionDisabled` write on `DisabledAccount`, return it from `findDisabled` and `findAccountState`, clear it with the state, and match `transitionDisabled` on reason and ref. Rows closed before the upgrade keep a NULL ref and still match. The Redis stores need nothing new.

  <details><summary>Details</summary>

  An erasure closes the account, ends its sessions through the epoch fence, deletes every link and code, lets each plugin delete what it keeps (`onAccountDeleted`: memberships, invitations sent and received, API keys, provider links, the second factor, recovery codes and trusted devices), and deletes the user row last, so a failed step leaves a closed account and a repeat finishes. The membership plugin refuses to delete the last admin of a scope (`last_admin`) unless the app passes a decision for it: give the role to another member, or delete the scope; a decision for a scope the account is not the last admin of is ignored, and the plugin refuses to add a user whose deletion is pending or under way (`forbidden`, reason `target_being_deleted`, checked after `canManage`; a user id the user store does not hold is still the app's call). After the user row, the new `afterAccountDeleted` hook sweeps once more for rows written during the erasure: the membership plugin removes a membership added meanwhile and the invitations plugin deletes invitations sent by and to the account again; each sweep hook gets at most 10 seconds, and one that throws or runs longer is logged and named on `account.deleted` as `data.sweepFailed` (plugin ids, or `app`), and the deletion still answers `deleted`. An erasure takes the disabled state over with reason `deletion` before anything else, so the cancel link and `accounts.enable` cannot open an account it is erasing, and the job of the erasure's own request (or retry) finishes such an account at once. The job keeps the `deleteAt` the mail named and carries its request's id (`requestId`, a random 128-bit id stored beside the closed state), which the erasure keeps on the account: a job whose request was cancelled answers `not_pending`, even after the owner asked again and even once the later request's erasure is under way, so only the current request's job erases, with that request's decisions. Support's `accounts.delete` writes an id of its own, so no request's job finishes an erasure support began, even in the same millisecond or after a clock step back. `AccountStepError.requestId` names the id of an erasure a failed step left: a retry job carries only the owner's own ids (its request's, or the owner's failed immediate erasure's), and a job with the id of support's erasure answers `not_pending`. `accounts.delete` refuses the actor `self`, which only the owner's request writes (the new `{ result: 'actor_reserved' }`, nothing written); give each support agent an actor of its own, since a scoped repeat joins only the erasure its own actor began. The decisions of the run that began an erasure are the ones that apply: `accounts.delete` without `scopes` finishes an erasure under way with the decisions already in force (or answers `last_admin` while a scope still needs one only that run carries), and `accounts.delete` with `scopes` answers the new `{ result: 'erasure_in_progress' }` and writes nothing, unless it repeats the run that began the erasure: its new `requestId` is that run's id and the erasure was begun by the same support `actor` (never an owner's request or its job, and never an account closed for deletion with no id). The owner's `requestDeletion` without a grace period never joins an erasure under way: when support's erasure took the account over after the session check, it answers `session_expired` (reason `disabled_account`) and changes nothing. With `accounts.deletion.tombstone` the row is kept soft-deleted with its address replaced by a keyed hash (its other columns stay). The Prisma schema comments no longer suggest deleting the session epoch row with the user: keep it. `account.deleted` carries a keyed pseudonym of the user id (`accounts.auditPseudonym`) for apps that pseudonymise their audit trail. The new Learn page, Erasure and audit trails, explains the order and the audit retention choices. Attack tests A222 to A228.

  </details>

- `@noctcore/auth`: An email change, a verification, a password reset or change and a sign-up (plain or by invitation) whose store write committed but threw now read the account back and finish. ([#585](https://github.com/noctcore/auth/pull/585), [docs](https://noctcore.github.io/auth/learn/email-change/))

  **Behaviour change:** when the address write of an email change confirm throws and the account then holds the new address, the confirm answers as on success, with the `email-changed` mail to the old address, the `email.changed` event, every session ended and a new session; when it does not, a verified old address is mailed its revert link with the new `uncertain: true` field of `email-changed` and every session of the account is ended before the confirm rejects with the store's error, since a write still running may commit later; when the read back fails too, `email.change_failed` is also written with reason `email_change_unconfirmed`, `review: true` and, when the old address was not verified, `revertible: false`. A verification whose mark throws does the same: a landed mark ends every session, writes `email.verified` and answers as on success, and a mark not seen or a failed read back ends every session before the error is thrown. A password reset or change whose write throws while the account holds the new hash answers as on success, with the `password.reset` or `password.changed` event and the mail. `auth.register` and the invitation `register` whose user store `create` throws after the account holding this sign-up's password hash was written go on with that account (hooks, `register.created`, the verification mail, or the invitation's membership and session) instead of rejecting; a taken address and a new one that answer make the same store calls as before.

  <details><summary>Details</summary>

  Before, each of these flows stopped at the throw: an email change left the address moved with the owner's sessions live, no mail with the revert link and no audit row, while the stored link that nobody received blocked the next change; a verification could leave a squatter's session live. Attack tests A229 (the email change) and A230 (the verification).

  The `PasswordHasher` contract now says that `hash` salts every call, so two hashes of the same password differ: the read back of a password write and of a sign-up recognises the write by its hash. An unsalted custom hasher could read a write that threw before it committed as landed. The OAuth sign-up does not read its `create` back: an account without a password carries nothing of its own, so a lost answer there still rejects.

  </details>

- `@noctcore/auth`, `@noctcore/auth-drizzle`, `@noctcore/auth-prisma`, `@noctcore/auth-trpc`: `auth.oauth.refreshProviderTokens` refreshes a linked provider's tokens one call at a time per account, and stores a rotated refresh token before it answers. ([#588](https://github.com/noctcore/auth/pull/588), [docs](https://noctcore.github.io/auth/build/oidc/#refreshing-provider-tokens))

  **Behaviour change:** an empty refresh token is read as none, whether a provider sends it now or an earlier version kept it, so `providerTokens` answers `refreshToken: null` for it instead of an empty string.

  **Action needed:** a `switch` or a map over `AuthErrorCode` that checks it is exhaustive (a `ResultMessages` map too) must handle the new code `oauth_reconnect_required`.

  <details><summary>Details</summary>

  With `tokens: { cipher }` on the OAuth plugin, `refreshProviderTokens({ session, provider })` answers the kept access token while it has more than 60 seconds left (`REFRESH_SKEW_MS`), and otherwise sends the kept refresh token to the provider. A token whose expiry the provider did not give is answered for a minute after a refresh stored it (`UNDATED_FRESH_MS`). A refresh takes a claim in the counter store keyed on the provider account, so two calls for one account, in one process or in several on the same counter store, make one provider call: the second waits for the claim to go (looking again after 100 ms, then at doubling gaps of at most a second) and answers with what the first stored. The claim lasts twice the HTTP timeout plus 10 seconds. The provider calls are limited per account by the new `perRefresh` option (5 a minute by default); over it the call answers `rate_limited`, and so do the calls waiting for it. A provider that does not rotate keeps the refresh token it had.

  The new tokens are written through the new optional `ProviderAccountStore.replaceTokens`, which writes only while the row is still the user's and still holds the tokens the refresh read, in one atomic step; a revoked grant's tokens are dropped the same way. `PrismaProviderAccountStore`, `DrizzleProviderAccountStore` and `MemoryProviderAccountStore` have it, and `providerAccountStoreConformance` checks it on a store that has it. `PrismaProviderAccountStore` sends a replace that failed with a write conflict (P2034, as at PostgreSQL's REPEATABLE READ or SERIALIZABLE) again, so one that lost to a concurrent write answers false instead of throwing; after three such conflicts in a row it still throws. A store without it is read again just before the write (`setTokens`) instead, where a sign-in or a relink of the subject to another user landing in between is overwritten. Audit rows of a refusal for a linked account, `token_unreadable` from `providerTokens` included, name the provider in `data.provider`. Only a revoked grant (`invalid_grant`, or a code the provider names, such as GitHub's `bad_refresh_token` in a 200) drops the kept tokens; the link stays and the call answers the new `oauth_reconnect_required`, which a sign-in through the provider clears by storing new tokens. Any other failure answers `oauth_failed` (reason `refresh_failed`) and keeps the tokens. The session is read live first and the link is looked up among that user's own links. Without `tokens` the call throws `AuthConfigError`.

  `oidc()`, `google()`, `entraId()`, `github()` and `discord()` refresh at their token endpoints. A custom `OAuthProvider` gains an optional `refresh(input, context)`, built on the new `refreshTokens` helper (`RefreshTokensInput`, `RefreshInput`); `OAuthError` gains `tokenError`, the RFC 6749 `error` code of a refused token request (`TOKEN_ERROR_CODES`, `TokenErrorCode`). The tRPC adapter maps `oauth_reconnect_required` to `FORBIDDEN`. Attack tests A231 and A232.

  </details>

- `@noctcore/auth`: Sign users in from an app's own tests: `testUser`, `testSession`, `authenticatorCode`, a test captcha and an in-memory OpenID Connect provider in `@noctcore/auth/testing`, refused in production. ([#596](https://github.com/noctcore/auth/pull/596), [docs](https://noctcore.github.io/auth/build/testing-your-app/))

  **Behaviour change:** `createAuth` now refuses to start in a process that loaded `@noctcore/auth/testing` (its entry point, or one of its memory stores or fakes) unless the config says `allowTestHelpers: true`, and under `NODE_ENV=production` it refuses that process, a config holding a test helper, and the flag itself.

  **Action needed:** every test that builds an auth with the memory stores, the fakes or the new helpers passes `allowTestHelpers: true` in the config it gives `createAuth`, from the test code, never from an environment variable. An app whose own factory builds the auth takes the flag as an argument for its tests, as the starter kits do.

  <details><summary>Details</summary>

  `testUser({ auth, email, password?, verified?, twoFactor?, captchaToken? })` makes the account through `auth.register`, so the email rules, the password policy, the captcha, the limits and the hooks apply; `verified` redeems a verification link through `auth.verifyEmailLink`, and `twoFactor` enrolls a TOTP factor through the two-factor plugin and answers its secret and recovery codes. `testSession({ auth, userId, attributes?, secondFactor?, rememberMe?, csrf? })` issues a session through the core's issue path, so the epoch fence, the `sessionAttributes` hooks, the attribute schema and the `beforeSessionCreate` hooks apply, and answers the cookies, a `Cookie` header, the CSRF token bound to the session (with `csrf`) and a Playwright storage state. `secondFactor` is `'none'`, `'verified'` (the sign-in a passed challenge issues) or `'pending'` (an enrollment started). `IssueOptions` of the plugin context gains an optional `attributes` the session starts from, which the hooks and the schema see as on any sign-in.

  `testCaptcha()` passes one fixed token (`TEST_CAPTCHA_TOKEN`, or the one given), compared in constant time as a string, refuses every other, and refuses every token once `NODE_ENV` says production. `testOidcProvider()` serves discovery, a key set and a token endpoint from memory, checks the code, the `redirect_uri`, the PKCE verifier and the client, and answers an ID token signed RS256 with a fixed test RSA key (published in the package), which an app's unchanged `oidc()` accepts through its `fetch`, or ES256 with a key derived from a seed (`algorithm: 'ES256'`); its `provider()` goes into `oauth({ providers })`, its `approve(url)` is the authorization endpoint, and it never opens a socket. A token it signs fails at a normal provider setup, whose key set is the real provider's.

  The record of the import is a non-configurable property on `globalThis` under a `Symbol.for` key, so a second copy of the package sees it, and the memory stores and fakes write it again when one is made, so a bundle that dropped the entry point's own call is still refused once it makes one (`check:package` runs the refusal against the packed package, from ESM, CommonJS and an esbuild bundle). Each helper refuses to run under production, and `testUser` and `testSession` refuse an auth made without the flag or a copy of one. The starter kits' end-to-end suites use the helpers: the Node kit against Postgres and Redis, and the Next.js Prisma kit from a Playwright global setup. Attack tests A244 to A247.

  </details>

- `@noctcore/auth`, `@noctcore/auth-prisma`, `@noctcore/auth-redis`: Export the auth data held for an account, for an access request: `auth.accounts.exportData` (support) and `auth.accounts.exportOwnData` (the owner), with secrets left out by construction. ([#595](https://github.com/noctcore/auth/pull/595), [docs](https://noctcore.github.io/auth/build/account-deletion/#access-requests))

  **Action needed:** a `switch` over `AuthEventType` that checks it is exhaustive must handle the new `account.exported` and `account.export_refused` events, and one over `Door` the new `account-export` door. A custom two-factor store needs the new optional `listTrustedDevices`, and a custom invitation store the new optional `listByInviter` and `listByEmail`, before your app exports an account with those plugins installed: the export throws `AuthConfigError` naming the method without them. To export the audit trail, give your `AuditSink` the new optional `forUser`.

  <details><summary>Details</summary>

  Both calls answer one typed, versioned document (`AccountExport`, `format: 'noctcore-auth-account-export'`, `version: 1`), whose JSON Schema is published with the docs at `/auth/schemas/account-export-v1.json` and checked against the type by a test. It holds the address and whether it is verified, the pending actions, each live session by its public handle (created, last active, expiry, IP, user agent), the current lock, and a section from each plugin through the new `accountExport` hook: the second factor (set up or not, its method and date, recovery codes left, each trusted device's dates), provider links (provider, subject, issuer, date, and whether an access and a refresh token are kept, with the access token's expiry), API keys (public prefix, name, dates), memberships and invitations sent and received. A plugin's section is null when the plugin is not installed. With an audit sink that has `forUser`, the account's audit rows come too, newest first, with their type and time but never their reason or data, up to 10 000 (`ACCOUNT_EXPORT_AUDIT_LIMIT`, `audit.complete` false beyond, also for a sink that answers more rows than asked). Their IP address and user agent come only with the new `accounts.export.auditRequestMeta: 'all'` (default `'none'`): a row is filed under the account it is about, so a support agent's request and an attacker's failed sign-in carry their own address, and `'all'` hands those to the user.

  No password hash, session store key, token or token hash, TOTP secret, recovery code or its hash, provider token or API key hash reaches the document: the core copies each section field by field from the names the type declares, whatever a store or a hook hands over, so no other field reaches it (a hook of your own must still keep secrets out of the text fields it fills, such as a key's name), and a hook that answers a section no type names, a section another hook answered or a field of the wrong type throws `AuthConfigError`. `exportData` is an admin call that trusts its caller, has no rate limit (throttle your support route) and answers `{ result: 'missing' }` for no live user. `exportOwnData` reads the session through `requireActingSession` with fresh authentication, so a session past `session.freshAuthAge`, a signed-out one, one of a closed account or one whose account owes an action is refused, refuses a session the two-factor enforcement confines to enrolling a factor (`two_factor_enrollment_required`, as the flows that mint a credential do), then asks the `beforeSensitiveAction` hooks with the new action `account_export` (the two-factor plugin asks for a step-up or a code), and once every check passed spends the new per-user door `throttle.doors['account-export']` (3 per hour by default, `rate_limited` beyond); a session object naming another user or nobody gets the refusal a signed-out session gets, and a live session whose user row is gone gets the document of an empty account. No `account.exported` row is written for an export that sees an erasure under way or its row gone. Deliver the file through a signed, short-lived download.

  The Prisma, Redis and in-memory two-factor and invitation stores implement the new list methods (the Redis invitation store walks its rows with `SCAN` for `listByEmail`, as for `deleteByEmail`), `twoFactorStoreConformance` and `invitationStoreConformance` run a list case on a store that has them, and the new `auditSinkConformance` checks `forUser`. The test helper `recordingAudit` now keeps each row's time and request data and reads them back with `forUser`; it takes an optional `clock`. Attack tests A241 to A243.

  </details>

- `@noctcore/auth`, `@noctcore/auth-drizzle`, `@noctcore/auth-nestjs`, `@noctcore/auth-nextjs`, `@noctcore/auth-prisma`, `@noctcore/auth-trpc`: `auth.accounts.requireAction` makes a user finish an action before the app opens for them (a forced password change, a verified address, your terms), confining their sessions instead of ending them. ([#594](https://github.com/noctcore/auth/pull/594), [docs](https://noctcore.github.io/auth/build/required-actions/))

  **Behaviour change:** nothing changes for an app whose user store keeps no pending actions, except that a `sessionStanding` hook may now return only `twoFactor` (validation sets `pendingActions` itself, from the store, last), and the messages bundle grew from 16379 to 16904 bytes minified (its budget is raised from 16384 to 17408 bytes). With the actions mapped, a session whose account owes one is refused with `action_required` by every adapter route that needs a session and is not marked for it, and by every flow that acts for the user, the invitations and membership plugins included (they answered `session_expired` for every refusal of their session check and now pass `action_required` on). A public route not marked for it (a Nest `@Public()` route, a tRPC public procedure, a Next.js `session: 'optional'` entry) is not refused, since it answers visitors too, but it gets no session there: this is a choice of the adapters, the same in all three, so a page that renders for visitors still renders, and its handler is never handed the confined session. A tRPC procedure with no access rule (a bare `t.procedure`, or one built only on `csrf`) is none of these and still sees the raw `ctx.auth.session`; `assertProceduresGuarded` refuses such a procedure. `IssuedSession` gains `pendingActions`, so code that builds one by hand must add it.

  **Action needed:** a `switch` or a map over `AuthErrorCode` that checks it is exhaustive (a `ResultMessages` map too), or over the Next.js adapter's `RefusalCode`, must handle the new codes `action_required` and `password_unchanged`. To keep the actions, add a nullable text column to your user table and name it: `fields.pendingActions` (`pendingActions String?`) on Prisma, `columns.pendingActions` with `authPendingActionsColumns()` on Drizzle. Existing rows read as no action.

  <details><summary>Details</summary>

  `auth.accounts.requireAction({ userId, action, actor?, meta? })` adds an action and `clearAction` takes one off; `pendingActions(userId)` lists them for a support page. The built-in actions clear themselves: `change-password` when a `changePassword` the account owes writes a new password, `verify-email` when the address is verified. An app's own action (lowercase words joined by hyphens, at most 64 characters, such as `accept-terms`) clears only through `clearAction`, from what the server recorded. Both calls audit (`account.action_required`, `account.action_cleared`) with the action, and with the actor when one is given: `self` for a built-in action the user finished and `breach-check` for the breach check. An app may not name either, in any case, with spaces around it or in a compatibility form (NFKC), and an actor with a format character (a zero-width or direction mark) is refused; lookalike letters from another script (a Cyrillic `ѕ`, a Unicode hyphen) are not caught. A store write that throws is read back, and one that landed goes on as if the store had answered.

  Validation reads the actions from the user store on every request (with the disabled state in one read when the store has `findAccountState`) and attaches them as `session.pendingActions`, so an action set while a session is live confines it from its next request, in every process, and no session is ended. Every sign-in answers with them in `session.pendingActions`. The NestJS guard lets such a session reach only a route marked `@PendingAction(...actions)` (or `'*'`), the tRPC middlewares only a procedure whose meta `pendingActions` names one (an open subscription ends when it is revalidated), and the Next.js guards only an entry with `allowActions`; every other route that needs a session answers `action_required` (403, FORBIDDEN on tRPC). On a public route without the mark, `@CurrentSession()` and `@CurrentUser()` are null, `ctx.auth.session` is null and `ctx.auth.user()` answers null, and an optional entry gets `signedIn: null`; a sign-out there still ends the session, from its cookie. The Next.js `getSession()` applies no guard: it returns such a session as it is, with its `pendingActions`. A mark opens nothing else, and a name that is not an action name throws `AuthConfigError` at startup. `describeRoutes` lists each Nest route's marks.

  In the core, `requireActingSession` refuses such a session, so no new API key (a grant redeemed after the action included), address change, second factor change, step-up proof, provider link, device approval, invitation or membership change goes through; revoking another device or every other one, a password change the account does not owe and a verification it does not owe are refused too, and `requireFreshAuth(session, { action? })` passes only for the action a route serves. Signing out, listing the sessions, `revokeAll`, re-authentication (its new session stays confined) and the plugin methods that only read or take away stay open. API keys made before the action keep acting: only sessions are confined.

  A forced password change (`change-password` pending) asks for the current password, refuses the current one again with the new result code `password_unchanged` (typed the same, in another Unicode form, or one the stored hash accepts anyway), ends every other session, then clears the action and re-issues the session without it, in that order. It fails closed: when ending the other sessions failed (the session store threw, or a `secureAccount` hook did), the action stays and the call throws, so the user changes the password again. Only a change the account owes clears it, so a change that started before an admin required the action leaves it. A password reset does not clear it. With `password.breachCheckAtLogin`, the new `password.requireChangeOnBreach` requires `change-password` of an account whose password the check at login finds breached, on every such login, and only while the account still holds the password that was checked (the hash the login verified, or another login's rehash of it), read just before the write: a change whose write lands between that read and the write still leaves the action. The check runs after the sign-in answered, so its session is confined from the first request after the check has written the action.

  `UserStore` gains the optional `findPendingActions`, `addPendingAction` and `removePendingAction` (all three or none, checked by `createAuth`) and `AccountState.pendingActions`, and the user store conformance suite checks them (sorted names, concurrent adds and removals of one action and of different ones, soft-deleted and tombstoned users). The memory, Prisma and Drizzle user stores have them: Prisma as a compare-and-set on the column, tried again when another write changed it first (a write conflict, P2034, counts as a lost try), Drizzle as one `UPDATE`. Attack tests A233 to A240.

  </details>

### Fixes

- `@noctcore/auth`, `@noctcore/auth-drizzle`, `@noctcore/auth-nestjs`, `@noctcore/auth-nextjs`, `@noctcore/auth-prisma`, `@noctcore/auth-redis`, `@noctcore/auth-trpc`: Every published `@noctcore/auth*` package now ships its `LICENSE` file, and `@noctcore/auth` ships the notices of the code it bundles. ([#581](https://github.com/noctcore/auth/pull/581))

  <details><summary>Details</summary>

  `@noctcore/auth` bundles `arctic` and several `@oslojs` packages into its built files. Their names, versions and MIT licence texts are now in `THIRD_PARTY_NOTICES` in the package.

  </details>

- `@noctcore/auth`: `createAuth` reuses an `email.domainPolicy` rule list it has already resolved under a built-in `email.normalize` policy. ([#584](https://github.com/noctcore/auth/pull/584))

  <details><summary>Details</summary>

  It matters with a long list such as `disposableDomainRules`, which a process that builds several instances
  resolved every time. A list is resolved again when its entries have changed since, and a custom
  `email.normalize` function resolves it for every instance.

  </details>

## 0.19.0 (2026-12-22)

### Behaviour changes and actions needed

- `@noctcore/auth`: New support calls: `auth.admin.sessions.list`, `revoke` and `revokeAll` for another user's sessions, and `auth.admin.sendPasswordReset` to mail a user a normal reset. ([#562](https://github.com/noctcore/auth/pull/562), [docs](https://noctcore.github.io/auth/build/support-tools/))

  **Behaviour change:** `createAuth` refuses a plugin whose id is `admin`, since the core flows now hold that name. An error thrown by your `urls.resetPassword` is replaced by `Error('urls.resetPassword threw; no reset mail was sent')` and logged by class only, on a user's reset as well, so it cannot carry the token. The `Mailer failed` log line now carries the mailer error's class name only, for every mail, so a mailer error that quotes the mail cannot write a link or code into your logs.

  **Action needed:** an `onSessionsRevoked` hook of your own that ends state for every reason it does not list will now also run for the new reason `admin`; add it to that list if support ending sessions should leave the state alone.

  <details><summary>Details</summary>

  The calls are admin calls: they trust their caller, so run your own role check first and never put them on a user-facing route. Each takes an `actor` (your support user's id, or a named system actor) and writes it into its audit rows as `data.actor`. `list` answers the user's live sessions by public handle, never a store key, and writes `admin.sessions_listed`. `revoke` ends the one session a handle names, marking it ended first so a re-issue of it already under way (a step-up, a password change, a device-code poll) deletes its replacement and answers `session_expired` (the mark lives in the counter store, so it needs a store every process shares; a re-issue that cannot read it on two tries keeps its session and logs `Ended-session mark unreadable; the re-issue went ahead`); `revokeAll` ends every session through the epoch fence, so a sign-in racing it mints a session that never validates, and voids a pending email change. Both report to `onSessionsRevoked` with reason `admin`, so the two-factor plugin deletes the user's trusted devices and the invitations plugin deletes the invitations the user sent; neither runs `secureAccount`. `sendPasswordReset` runs the per-account work of a user's own reset request for one user id: the same link or code and rules, the `beforePasswordResetRequest` hooks and the per-account mail limit, mailed to the address the account holds, with no request meta in the mail. It waits for `mailer.send` itself, so `background.maxPending` cannot drop the mail: it answers `{ sent: true }` once `mailer.send` resolved and `{ sent: false, reason: 'mail_failed' }` when it threw (`mail_timeout` when it did not settle within 30 seconds), writing `password.reset_issued` only once the mailer took the mail and `password.reset_request_ignored` with that reason otherwise, other reasons when nothing was sent, never the link, code or token, and applying the reset asks for the second factor like any reset. Attack tests A215 to A218.

  </details>

- `@noctcore/auth`, `@noctcore/auth-nestjs`, `@noctcore/auth-nextjs`, `@noctcore/auth-trpc`: `checkProduction` reports the "Going to production" items the code can see, `assertProductionReady` refuses an unsafe production start, and the kits run it on boot. ([#563](https://github.com/noctcore/auth/pull/563), [docs](https://noctcore.github.io/auth/start/going-to-production/#check-it-at-startup))

  **Behaviour change:** when `NODE_ENV` is `production`, the NestJS module, the Next.js adapter and the tRPC adapter now run the check at boot and log each finding through the auth's `logger` (`Production check <id>: ...`); the default logger drops them, so pass a `logger` to see them. Nothing is refused unless you set `productionCheck: true` or `{ accept: [...] }`; `productionCheck: false` turns it off.

  <details><summary>Details</summary>

  Each finding has an `id`, a `severity` (`error` or `warning`), a `message` that never contains a secret value and a `docs` link to its row on the page. The checks: secure cookies, `trustedHops` set and well formed, CSRF origins present and not local, the secret and previous secrets valid and apart from the CSRF secrets, user, session, token and counter stores and every store a plugin declares not marked not for production, a hasher and a mailer not so marked, the breach check on and an audit sink not so marked. `assertProductionReady` throws in production on every error-level finding not accepted by id, and returns the findings elsewhere. The in-memory stores, the recording mailer and audit sink and the plain hasher of `@noctcore/auth/testing` now carry the `NOT_FOR_PRODUCTION` marker the store, mailer, hasher and audit checks read, and every plugin of the package declares its store (`AuthPlugin.stores`) for the check; mark your own stand-ins with `markNotForProduction(value, reason)`.

  </details>

- `@noctcore/auth`: An email change gives its revert link, its notice and its hold only to an old address the account had verified. ([#573](https://github.com/noctcore/auth/pull/573), [docs](https://noctcore.github.io/auth/learn/email-change/))

  **Behaviour change:** after a change from an address that was never verified, nothing is mailed to that address, it is not held, and the change cannot be reverted. The `email.changed` audit row then carries `revertible: false`. An app that never verifies addresses no longer has a revert.

  **Action needed:** revert links stored by earlier versions do not say whether the old address was verified, and they keep working until they expire (7 days by default). To end them now, delete the `email-revert` and `email-reserved` token rows when you upgrade, except those of accounts with an `email-revert-lockout` row (see the limits in the email change guide).

  <details><summary>Details</summary>

  "Verified" is the account's `emailVerified` flag. With `emailVerification.linkWithoutSession` on, whoever opens the mailed link sets that flag, so such an address still gets the revert link. The user may change the address again at once, since no revert is pending. The flag is read again just before the link is issued, and new revert links carry a `verified` marker in their token row, so a later version can tell them apart. No schema change. Attack test A220 covers it.

  </details>

- `@noctcore/auth`: A mail dropped by `background.maxPending` no longer voids an older reset or email change code or blocks an invite, and the mail with an email change's revert link is never dropped. ([#574](https://github.com/noctcore/auth/pull/574), [docs](https://noctcore.github.io/auth/build/mail/#keeping-sends-alive-and-bounding-them))

  **Behaviour change:** `requestEmailChange` answers before the code or link is stored, so an error while storing it, or one thrown by `urls.confirmEmailChange`, is logged and no longer thrown. On a runtime that freezes after the response, set `background.waitUntil`: without it the code or link may not be stored, or may replace the older one without being mailed. `invitations.create` answers `rate_limited` (reason `invitation_mail_dropped`) and stores nothing when the queue has no room for its mail. A second confirm of an email change that runs beside another one of the same account answers `rate_limited` (reason `email_change_in_progress`), so it cannot void the revert link of the first. A dropped reset mail writes no `password.reset_issued` row, and `jobs.processPasswordReset` rejects for one, so your queue can try the job again. An email change mails the old address its revert link and writes `email.changed` right after the address moves, before it ends the sessions, so a failing session store no longer costs the owner the link (the confirm still throws). The confirm then issues its session at the epoch it reads after the revocation: when the change is reverted meanwhile, or a `beforeSessionCreate` hook ends the user's sessions itself, it answers `session_expired` and the user signs in again; the change stands unless it was reverted. The background tasks `mail email-change-confirm` and `mail email-change-in-use` are now both `mail email-change`.

  <details><summary>Details</summary>

  The claim that keeps confirms apart lives in the counter store and lapses after a minute. Attack test A221 covers the revert link.

  </details>

- `@noctcore/auth`: Plugins get `context.storeAndMail`, which stores something and mails it in one background task, so a mail dropped by `background.maxPending` stores nothing either. ([#574](https://github.com/noctcore/auth/pull/574), [docs](https://noctcore.github.io/auth/build/mail/#keeping-sends-alive-and-bounding-them))

  **Action needed:** only if you wrote a test double of `PluginContext` by hand. Add `storeAndMail` to it, or it no longer typechecks, and a plugin that calls the method (the invitations plugin does) fails against it.

  <details><summary>Details</summary>

  It answers `handed-over`, `nothing-to-mail` (your `store` answered null) or `dropped`, typed as `StoreAndMailOutcome`, and rejects with the error of your `store`. `context.mail` is unchanged and stays the call for a mail that stores nothing first.

  </details>

- `@noctcore/auth`: `requestEmailVerification` keeps the old code or link when `background.maxPending` drops the new mail, and an error from an email change or invitation link builder no longer carries the token. ([#572](https://github.com/noctcore/auth/pull/572), [docs](https://noctcore.github.io/auth/build/mail/#keeping-sends-alive-and-bounding-them))

  **Behaviour change:** `requestEmailVerification` answers before the new code or link is stored, so an error while storing it, or one thrown by `urls.verifyEmail`, is logged and the answer stays `{ sent: true }`, as at sign-up. On a runtime that freezes after the response, set `background.waitUntil`: without it the new code or link may not be stored at all, not only not mailed. An error thrown by `urls.confirmEmailChange` or `urls.revertEmailChange`, or by the `url` of `invitations`, is replaced by one such as `Error('urls.confirmEmailChange threw; no email change mail was sent')` and logged by class only.

  <details><summary>Details</summary>

  The code or link and its mail are now one background task (`verification mail`), as they are at sign-up and for `resendEmailVerification`: dropped, it replaces nothing and writes no `email.verification_sent` row. An invitation whose `url` throws is no longer stored either, so the next one to that address is not refused as a duplicate of an invitation nobody was mailed. The docs also say that the device-code plugin's `store` cannot be a token table with a foreign key to your users.

  </details>

- `@noctcore/auth`, `@noctcore/auth-trpc`: `auth.resendEmailVerification` mails a new verification code or link to an address with no session, after sign-up or from a link that expired, with the same answer for every address. ([#571](https://github.com/noctcore/auth/pull/571), [docs](https://noctcore.github.io/auth/learn/email-verification/))

  **Behaviour change:** an error thrown by your `urls.verifyEmail` is replaced by `Error('urls.verifyEmail threw; no verification mail was sent')` and logged by class only, at sign-up and for `requestEmailVerification` too, so it cannot carry the token into your logs.

  <details><summary>Details</summary>

  `requestEmailVerification` still needs a session. The new call takes `{ email, captchaToken?, meta }` and answers `ok` for an unknown, a verified, a disabled and an unverified address alike, with the lookup and the mail off the response path. It is limited by two new doors: `email-verification-resend` (10 a minute per client IP, answered as `rate_limited`) and `email-verification-address` (3 per address in a fixed hour, from every client, never answered). A new mail replaces the one before, as every resend does; one dropped under `background.maxPending` replaces nothing. With `captcha` configured it is checked under the door `email-verification`, so a widget used with `checkAction` needs that action. It writes the new audit events `email.verification_requested` and `email.verification_request_ignored`; a sink that lists every event type needs both. `@noctcore/auth-trpc` exports `resendEmailVerificationInput`. Attack tests A003 and A004 cover it.

  </details>

### New

- `@noctcore/auth`: `entraId()` in `@noctcore/auth/oauth` signs people in with Microsoft Entra ID work and school accounts, for one organisation or many. ([#570](https://github.com/noctcore/auth/pull/570), [docs](https://noctcore.github.io/auth/build/entra-id/))

  <details><summary>Details</summary>

  An app open to several organisations has no single issuer, so `oidc()` could not serve it. `entraId()` builds the issuer from each ID token's own tenant and verifies the token against it, with a key published for that issuer. `tenant` names one tenant or `organizations`, and `allowedTenants` lists the ones that may sign in; anyone else, and anyone signing in as a personal account, is refused (`tenant_not_allowed`). A guest of an admitted tenant is admitted, a personal account invited there included. A list that names nobody is refused at startup, a key that is there but `undefined` included. The account is stored under the provider id `microsoft`, the subject `<tid>:<oid>` and the issuer `https://login.microsoftonline.com`. The address links or creates an account only when the optional claim `xms_edov` is the boolean `true`, so the app registration has to request it. `authority` points it at a national cloud or a local stand-in. Attack test A219.

  </details>

- `@noctcore/auth`, `@noctcore/auth-prisma`: `oauth({ stateStore })` keeps the states of sign-ins in progress in a token store of their own, so your token table can have a foreign key to your users. ([#569](https://github.com/noctcore/auth/pull/569), [docs](https://noctcore.github.io/auth/build/oidc/#where-the-state-is-kept))

  <details><summary>Details</summary>

  A state is stored before anyone is known, under a `userId` no account has, so a token table with the `onDelete: Cascade` relation `auth.prisma` describes refused it and no provider sign-in could start. Pass any `TokenStore` on a table without that key: `@noctcore/auth-prisma` ships the `AuthOAuthState` model for it (`new PrismaTokenStore(prisma.authOAuthState)`). Without the option nothing changes: the states stay in `stores.tokens`. The device-code plugin also files rows under ids no account has, so with such a key its `store` needs a table without it too. The purpose the states are filed under is exported as `OAUTH_STATE_PURPOSE` from `@noctcore/auth/oauth`, for a store that routes tokens by purpose, and `checkProduction` reads the new store's not for production marker.

  </details>

### Fixes

- `@noctcore/auth-nextjs`: The presence proxy builds its sign-in redirect through a check that the target stays on the request's own origin. ([#561](https://github.com/noctcore/auth/pull/561))

- `@noctcore/auth-prisma`: A `logger` given to `PrismaUserStore` that throws or rejects no longer fails the sign-up or ends the process: its error is ignored. ([#576](https://github.com/noctcore/auth/pull/576))

- `@noctcore/auth`: A `logger` that throws or rejects no longer fails a flow or ends the process while an audit sink, a mailer or a background task is failing: its error is ignored. ([#575](https://github.com/noctcore/auth/pull/575))

  <details><summary>Details</summary>

  The same holds for the `logger` of `adoptLegacySessions`, of the captcha and breach checks, and for the logger the PBKDF2 and scrypt verifiers get.

  </details>

## 0.18.0 (2026-12-17)

### Behaviour changes and actions needed

- `@noctcore/auth`: `verifyPasswordResetCode` and `confirmEmailChangeCode` now refuse in `link` mode like an unknown code, and no longer spend attempts on the mailed link. ([#539](https://github.com/noctcore/auth/pull/539))

  **Behaviour change:** with `passwordReset.kind: 'link'` (the default) or `emailChange.kind: 'link'`, a wrong code no longer counts against the link's attempt budget, so anyone who knows an address (password reset needs no session) or holds the account's session (email change) can no longer remove the mailed link by guessing codes. A code was never accepted in these modes. The audit event for a wrong code also changes in `link` mode: `password.reset_code_failed` now carries reason `unknown` with no `userId` (it was `mismatch` or `exhausted` with the user's id), and `email.change_failed` carries reason `email_change_unknown` with no `userId` (it was `email_change_mismatch` or `email_change_exhausted` with the user's id). The public result stays `invalid_token`; its reason string follows (`reset_code_unknown`, `email_change_unknown`).

- `@noctcore/auth-nextjs`: `setCookie` in Next.js actions and route handlers now refuses a `maxAge` that is not a safe integer, such as `1e21`, which serializes as an invalid `Max-Age`. ([#531](https://github.com/noctcore/auth/pull/531))

  **Behaviour change:** `maxAge` values above `Number.MAX_SAFE_INTEGER` now throw `AuthConfigError` instead of writing a malformed `Max-Age` attribute.

- `@noctcore/auth`: `verifyEmailCode` now refuses in `emailVerification.kind: 'link'` mode like an unknown code, and no longer spends attempts on the mailed link. ([#530](https://github.com/noctcore/auth/pull/530))

  **Behaviour change:** in `link` mode a wrong code no longer counts against the link's attempt budget, so a client with a session can no longer remove the user's verification link by guessing codes. A code was never accepted in this mode. In `link` mode the `email.verification_failed` audit event for a wrong code also changes: its reason is now `unknown` with no `userId` (it was `mismatch` or `exhausted` with the user's id); the public result stays `invalid_token`.

- `@noctcore/auth`: Add `RESULT_CODES`, `messageFor` and `MAIL_EVENTS`: every client-visible result code and mail event with default English messages, also on `@noctcore/auth/messages`. ([#534](https://github.com/noctcore/auth/pull/534), [docs](https://noctcore.github.io/auth/build/translating/))

  **Behaviour change:** audit reasons that were spelled like a result code are renamed, so a reason passed to `messageFor` by mistake answers `internal`: `password_not_set` is `no_password`, `invalid_email` is `email_malformed`, `email_not_ascii` is `email_non_ascii`, `email_in_use` is `email_taken`, `email_unverified` is `email_not_verified`, `captcha_unavailable` is `captcha_unreachable`, `password_too_long` is `password_over_max_length`, `self_target` is `target_is_actor`, `last_admin` is `would_remove_last_admin`, `last_sign_in_method` is `only_sign_in_method`, and a session past its lifetime is `session_past_expiry` (was `session_expired`). A custom OAuth provider's `OAuthError` reason spelled like a code is recorded as `exchange_failed`. `apiKeys.revokeAllForUser` copies only `userId` and `meta` from its input, so a `reason` a JavaScript caller adds (the type never allowed one) no longer reaches the `api_key.revoked` audit row. Result codes do not change.

  **Action needed:** update dashboards, alerts and queries that match the old reasons in audit rows or metrics.

  <details><summary>Details</summary>

  `RESULT_CODES` lists each code a flow can return with what it means, the flows that return it, a default message for the end user and whether the message must stay generic (`enumerationSafe`). `AuthErrorCode` is now its keys, so a code without a catalogue entry does not compile. `messageFor(code, { locale, messages })` answers the app's message for the locale, then for its language (in any case: `pt-br` finds `pt-BR`), then the English default, and answers the `internal` message for any string that is not a code. Type an app's map with `satisfies ResultMessages` so a missing code fails the build; the map is keyed by code, never by audit reason, so the causes one code stands for share one message. `MAIL_EVENTS` lists every mail event type with its fields and a plain default subject and body to copy (the library still never renders or sends mail), typed for app templates by `MailTemplates`. `DEVICE_POLL_ERRORS` holds a default line for each device-code poll error. The docs gain a reference page rendered from the catalogue, a generated row per code on the troubleshooting page, and a Build guide on translating results and mails.

  </details>

- `@noctcore/auth`, `@noctcore/auth-nestjs`, `@noctcore/auth-trpc`: New `safeReturnTo` and `returnToCheck` check a `returnTo` or `next` parameter against open redirects, with `@ReturnTo` for NestJS and `returnToInput` for tRPC. ([#540](https://github.com/noctcore/auth/pull/540), [docs](https://noctcore.github.io/auth/learn/open-redirects/))

  **Behaviour change:** the OAuth plugin's `returnTo` now goes through the same check, so a return path with an encoded slash, backslash, percent sign or control character in its path (`/app/%2Fx`), a path that does not decode cleanly (a `%` without two hex digits after it, an overlong sequence such as `%c0%af`), a C1 control character or a trailing space becomes the fallback, and a `returnTo.allowed` entry or `fallback` of that shape is refused at startup.

  <details><summary>Details</summary>

  `safeReturnTo(value, { origin, allow, fallback })` parses the value with the URL parser against the configured origin (never the `Host` or `X-Forwarded-Host` header) and returns a path on that origin, a URL on an `allow` origin, or the required fallback. Other hosts, protocol-relative values, backslashes, control characters, user info (also after extra slashes, `https:///user@host`), more than two slashes after the scheme, schemes other than `http` and `https`, encoded slashes or a path that does not decode cleanly, and values over 1024 characters are refused (the limit is on the input; the returned target can be longer once percent-encoded). `@ReturnTo(options)` in `@noctcore/auth-nestjs` reads the query parameter from the request, and `returnToInput(options)` in `@noctcore/auth-trpc` is a Zod schema that parses a refused value to the fallback instead of an input error. The reference page is /reference/return-to/.

  </details>

- `@noctcore/auth`, `@noctcore/auth-drizzle`, `@noctcore/auth-prisma`, `@noctcore/auth-trpc`: `auth.accounts.disable`, `enable` and `status` close an account for now and open it again, ending every session, link, code, key and trusted device it holds. ([#544](https://github.com/noctcore/auth/pull/544), [docs](https://noctcore.github.io/auth/build/closing-accounts/))

  **Behaviour change:** `MemoryUserStore` from `@noctcore/auth/testing` now has the disabled state, so with it every sign-in and every validated request makes one more user store read, and a test that counts store calls sees `findDisabled`. `createAuth` refuses a user store that has some but not all of `findDisabled`, `disableAccount` and `enableAccount`, and an `accounts.revealDisabled` that is not `true` or `false`, or is `true` without the disabled state. The invitations plugin's `create`, `list` and `revoke` and `twoFactor.stepUp` now read the session live: a revoked, expired or idle session gets `session_expired` (reason `session_not_live` for invitations, `session_not_active` for `stepUp`) where it used to act.

  **Action needed:** `AuthErrorCode` has a new code, `account_disabled`. A map with an entry for every code (a `Record<AuthErrorCode, string>` of messages or statuses) needs one for it to typecheck.

  <details><summary>Details</summary>

  The disabled state is three nullable columns in the user store: when, the app's reason code and who. The Prisma store turns it on with `fields.disabledAt`, the Drizzle store with `columns.disabledAt` (`authDisabledColumns()` adds the columns); both are off unless named, so nothing changes for an app that does not migrate. A store of your own adds the three methods and runs the user store conformance cases, which include ten concurrent disables and the mint fence.

  `disable` writes the state, then ends every session through the epoch fence (reason `account-disabled`), voids the account's reset, verification and email change links and codes and an open second-factor challenge, and runs the new `onAccountDisabled` hooks: the API keys plugin revokes every key, the OAuth plugin drops stored provider tokens and keeps the links, the two-factor plugin deletes trusted devices and a pending enrolment, and the invitations plugin deletes the invitations the account sent. Every issue reads the epoch before the disabled state, so a sign-in racing the disable is fenced at mint. A step that fails does not stop the others; the call then throws `AccountStepError` naming them and is safe to repeat, and a repeat writes another `account.disabled` row marked `repeat`, so a closed account never ends up without one. That row carries the kept reason and actor, and the repeat's own as `repeatReason` and `repeatBy`; when the kept state cannot be read it is marked `keptUnread` instead and carries no `reason` or `actor`. `enable` voids the links again and restores nothing.

  These flows refuse a disabled account: login, reauthentication, password change, the reset request (no mail, the same answer), the reset link, code and ticket, email verification, email change, session validation (which ends a session left behind), invitations (accepted by the account or sent by it, and created, listed or revoked from its session), membership changes it makes (adding a member, changing a role, removing a member), API key creation and verification, device-code approvals, OAuth sign-in, linking and unlinking, which write no provider tokens or links for it, and the two-factor plugin's app-started challenge, enrolment and its confirmation, `stepUp`, `requireStepUp`, `disable` and new recovery codes, which write no factor, codes or step-up proof for it and spend no recovery code (a session or challenge the revocation missed included); a confirmation that a disable races deletes the factor and codes it wrote again. A recovery code that proves the factor at a sign-in's challenge (with `revealDisabled`, or a challenge made before the disable) or through `twoFactor.verifyProof` is spent like any proved code, the sign-in still refused; no other flow spends one. The email revert still works, on purpose, and so do the app's own admin calls such as `twoFactor.reset`. Login answers it like a wrong password, with the same work and lockout counting, unless `accounts.revealDisabled` is on; then the app's `sessionAttributes` and `beforeSessionCreate` hooks run as for any account, an account with a confirmed second factor gets its challenge (the right password is counted, rehashed and breach-checked as usual) and the answer is `account_disabled` only once the second factor proved correct, and an account without one gets `account_disabled` at the password, with no enrolment challenge even when a factor is required. A plugin reads `context.isAccountDisabled(userId)` before it issues anything, and `context.revealDisabled` to answer a sign-in it starts or finishes as the core does. The tRPC adapter maps `account_disabled` to `FORBIDDEN`. The reason and the actor go to the `account.disabled` audit row only.

  </details>

- `@noctcore/auth`: Cookie lifetimes from config are capped at 400 days: three options are refused above it at startup, and a persistent session cookie's `Max-Age` stops there. ([#548](https://github.com/noctcore/auth/pull/548), [docs](https://noctcore.github.io/auth/reference/configuration/#session))

  **Behaviour change:** an app that sets one of the three refused options above 400 days now fails to start with an `AuthConfigError` that names the option. Before, a value large enough made the cookie builders write `Max-Age` in exponent notation (`Max-Age=1e+21`), which browsers drop, so the cookie silently became a session cookie. `session.absoluteTtl` is not refused, because it reaches a cookie only when the session cookie is persistent without "remember me"; there the cookie is capped instead.

  **Action needed:** lower any of the three refused options that is above 400 days.

  <details><summary>Details</summary>

  `createAuth` now refuses `session.rememberMeTtl` and `throttle.lockout.deviceMaxAge` above 400 days, and `twoFactor()` refuses a `trustedDevices.ttl` above 400 days. A persistent session cookie's `Max-Age` now stops at 400 days even when `session.absoluteTtl` is longer; the session itself still lasts `absoluteTtl` on the server.

  </details>

- `@noctcore/auth`: The plugin context has `requireActingSession(session, { fresh? })`, the one check every shipped plugin method runs before it writes anything for the user of a session. ([#549](https://github.com/noctcore/auth/pull/549), [docs](https://noctcore.github.io/auth/build/closing-accounts/#plugins-of-your-own))

  **Behaviour change:** `invitations.accept` with a session now reads it live: a revoked, expired, idle or hand-built session answers `session_expired` (reason `session_not_live`) once the token is found, where it used to accept. With the disabled account state, a session of a disabled account the revocation missed gets `session_expired` (reason `disabled_account`) from `apiKeys.create`, `apiKeys.authorizeCreation` and `invitations.accept` (an API key grant and an accept without a session still answer `forbidden`), and from `oauth.providerTokens`, which hands it no provider token. Such a session is refused before freshness is checked and, on a device-code approval, before the approval budgets are counted. `twoFactor.status` and `twoFactor.revokeTrustedDevices` now read the session live too: a revoked, expired, idle or hand-built session, or one naming another user, answers `session_expired` (reason `session_not_active`) and reads or deletes nothing, where they used to act for `session.userId`; `status` also answers `session_expired` (reason `disabled_account`) for a session of a disabled account, while `revokeTrustedDevices` still forgets that account's devices. A value that is not a session object (null, a string) passed as the session to `apiKeys.create`, `apiKeys.authorizeCreation`, `oauth.authorizeLink`, `oauth.unlink`, `twoFactor.enroll`, `confirmEnrollment`, `stepUp`, `requireStepUp`, `status` or `revokeTrustedDevices` now answers `session_expired` (reason `session_not_active`), and `oauth.authorizeLink` for a provider the app does not configure answers `oauth_failed` (reason `unknown_provider`) as it does for any session; given null, 0.17 threw a TypeError there.

  <details><summary>Details</summary>

  `requireActingSession` reads the session live from the store, then the account's disabled state, then (with `fresh: true`) the freshness, and answers the live copy or `session_expired` (`session_not_active` or `disabled_account`) or `fresh_auth_required`. It writes no audit row. The API keys, device code, invitations, membership, OAuth and two-factor plugins now call it instead of their own checks; their other answers and audit reasons are unchanged. Some methods count the request on a per-IP limit before the check (`twoFactor.enroll`, `confirmEnrollment` and `stepUp`, `oauth.authorizeLink`, `invitations.accept`), and the OAuth callback also spends its one-time state and counts on the provider identity first. The methods that take a session but grant nothing keep acting for a disabled account on purpose: `apiKeys.list`, `revoke` and `revokeAll`, `deviceCode.lookup` and `deny`, `twoFactor.revokeTrustedDevices`, and `oauth.accounts`. Attack test A213 classifies every method of every plugin and fails for a session method that is neither guarded nor listed with its reason, for one filed as taking no session whose input has a `session` field or is a session object, and for a guarded one that, on a successful call, writes, counts or writes an audit row before the check other than the counts it declares.

  </details>

- `@noctcore/auth`: `migratingHasher` now bounds the legacy verifies that compute in JavaScript, the scrypt fallback yields to the event loop, and a PBKDF2 count Web Crypto refuses is logged. ([#550](https://github.com/noctcore/auth/pull/550), [docs](https://noctcore.github.io/auth/build/migrating-an-app/#existing-password-hashes))

  **Behaviour change:** at peak load, sign-ins against imported accounts are answered `rate_limited` with `retryAfterSeconds: 1` instead of being verified, when 32 legacy verifies already wait or 2 hold places for the same stored hash (it is not counted against the account's lockout or the IP's daily budget). A sign-in that presents a valid trusted-device cookie for the account takes a place from a small reserve beyond those bounds instead: each stored hash may hold one reserve place and four are held in all, so valid cookies for four other still-imported accounts can use up the shared reserve and refuse the owner's trusted device during a flood too, and one cookie is enough for an account whose stored value is identical to the owner's (one fixed salt, one password), or for a stolen copy of the owner's own cookie. `changePassword`, `reauthenticate` and a plugin's `ctx.verifyPassword` on an imported hash now wait behind the same queue instead of running at once, and can wait behind a flood. Raise `maxConcurrentVerifies`, `maxQueuedVerifies` or `maxVerifiesPerAccount` on `migratingHasher` to change the bound. Whoever can send three concurrent sign-ins to one address can tell an imported bcrypt account from an unknown address by the `rate_limited` answer to the third.

  <details><summary>Details</summary>

  Login verifies the stored hash on every attempt, a locked account included, and an imported cost 12 bcrypt hash costs about 0.3 s of JavaScript. With 64 wrong sign-ins at once against one such account, another sign-in waited about 160 ms for its turn of the event loop before this change and about 5 ms after it (measured on Bun). Verifies past the bound wait in lines per stored hash, served in turn, so a flood against one account does not hold another imported account behind it; accounts whose stored values are identical share a line. Only work that computes on the JavaScript thread takes a place (bcrypt, the scrypt JavaScript fallback): PBKDF2 on Web Crypto and scrypt on `node:crypto` never wait and are never refused by the bound. Hashes of the current format, unknown addresses and accounts with no password never wait either.

  `PasswordHasher` gains two optional members: `admit`, which login uses to take a place before it counts the attempt (with `trusted` for a sign-in that presents a valid trusted-device cookie), and `useLogger`, which `createAuth` calls with the app's logger when the app gave one. `LegacyHashVerifier` gains optional `useLogger`, which `migratingHasher` and `hmacPepperVerifier` hand on, `runsOnJavaScript`, and a third `bound` argument on `verify`; a verifier that says nothing is taken as computing in JavaScript.

  Where the runtime has no native scrypt (workerd without `nodejs_compat`) or the native one fails, the JavaScript scrypt now runs in slices of about 3 ms (measured on Bun) with a macrotask between them, as bcrypt does, and takes a place when it starts: the CPU per verify is the same, but other requests go on while it runs. When the native scrypt fails only at run time, the sign-ins admitted before the first failure (their verify may start after it) were admitted no place, so their fallback waits without limit and is never refused, and its places can hold the bound full so other imported sign-ins are refused until the line drains; a row the native scrypt refused at run time, and every row once it is broken (per module instance, a copy of the package), now computes in JavaScript with a place, so later sign-ins on it can be refused.

  On a runtime whose Web Crypto refuses a PBKDF2 iteration count (Cloudflare's deployed Workers refuse more than 100,000), the first such refusal in each copy of the library a bundle loads is logged through `createAuth`'s `logger` as one warning naming the digest and the count, never the password, the hash or the user; with no `logger` given nothing is logged. The sign-in still fails as a wrong password.

  </details>

- `@noctcore/auth`: A value that is not a session now gets `session_expired` from fourteen more plugin methods, with a refusal row that names no user. ([#557](https://github.com/noctcore/auth/pull/557))

  **Behaviour change:** these methods used to throw a TypeError, answer `forbidden`, or answer `session_expired` with reason `session_not_live` or `user_missing` and an audit row naming the value's `userId`. An app that passes the session it read from the store, or `null` for no session, is not affected.

  <details><summary>Details</summary>

  The reason is `session_not_active`, as the other methods that take a session already answer. The value is a string, or an object whose `id` or `userId` is not a string, and for every method but `invitations.accept` also `null` or `undefined`. The methods are `invitations.create`, `invitations.list`, `invitations.revoke`, `invitations.accept`, `membership.add`, `membership.changeRole`, `membership.remove`, `oauth.accounts`, `oauth.providerTokens`, `twoFactor.disable`, `twoFactor.regenerateRecoveryCodes`, `apiKeys.list`, `apiKeys.revoke` and `apiKeys.revokeAll`; each writes its own refusal row (`invitation.refused`, `membership.refused`, `oauth.failed`, `two_factor.refused` or `api_key.refused`) without a `userId`.

  On `invitations.accept` only `null` means no session. It answers this after the token and domain checks, as for a session that is not live; with `acceptWithoutSession` on, `undefined`, an empty string or `0` used to accept onto the account holding the invited address, and now gets `session_expired` too.

  </details>

- `@noctcore/auth`: The scrypt verifier now reports that it computes in JavaScript once the native `node:crypto` scrypt has failed at run time. ([#559](https://github.com/noctcore/auth/pull/559))

  **Behaviour change:** an imported scrypt account whose parameters the native scrypt refuses (from the first sign-in, with no failure at all), an imported scrypt account whose row the native scrypt refused at run time, and every imported scrypt account once the native scrypt is broken in this copy of the package, take a place under the bound on legacy verifies: a sign-in that finds none is answered `rate_limited` (with `retryAfterSeconds`) before its attempt is counted, where it used to wait. Rows with N * r * p above 2^20 (for example p of 3 or more at r=8 with N of 2^15 to 2^16, within the default limits) or a key above 64 bytes now compute in JavaScript on every runtime, Node and Bun included, where they were native, taking a place and the event-loop CPU of a JavaScript scrypt.

  <details><summary>Details</summary>

  `scryptVerifier().runsOnJavaScript` was true only where the runtime has no native scrypt, so a native scrypt that failed at run time sent every later sign-in through the unbounded run path: its JavaScript fallback waited without limit and was never refused. Now rows a native scrypt may refuse for known reasons take a place from the start: OpenSSL's rules (for example N not below 2^(16r), so `ln=16,r=1` is one), a key above 64 bytes (Deno before 2.8, a Rust scrypt crate, refuses them) and N * r * p above 2^20 (workerd's cost cap), the last two applied on every runtime. Other runtimes compute some of these, such as Bun and Deno 2.8+ on a tiny N with a large r, and those rows take a place too, which is safe. When a native scrypt fails on any other parameters, one tiny canonical native call (N 16, r 1, p 1, a 16-byte key) says why. If it succeeds, the native scrypt refused that row for a runtime-specific reason, so that (N, r, p, key length) alone, at most 64 rows per module instance, moves to JavaScript with a place and one warning names N, r, p and the key length. Only if the canary also fails (the native scrypt is broken), or a row is refused when 64 are already remembered (one warning says the cap was reached), does every scrypt hash compute in JavaScript with a place, with one warning naming the parameters. A warning is logged when `createAuth` was given a logger, possibly through another `createAuth`'s logger in the same copy of the package. Later sign-ins on such rows take a place through `admit` and are answered `rate_limited` past `maxQueuedVerifies` or `maxVerifiesPerAccount`, as bcrypt's are. Sign-ins admitted before the first failure (their verify may start after it) were admitted as native, so their JavaScript fallback still waits without limit and is never refused; a restart tries the native scrypt again.

  </details>

### New

- `@noctcore/auth`: New `@noctcore/auth/legacy-hashes`: `migratingHasher` and verify-only bcrypt, scrypt, PBKDF2 and HMAC-pepper verifiers, so imported password hashes sign in and upgrade to Argon2id. ([#541](https://github.com/noctcore/auth/pull/541), [docs](https://noctcore.github.io/auth/build/migrating-an-app/#existing-password-hashes))

  <details><summary>Details</summary>

  `migratingHasher({ current: argon2id(), legacy: [...] })` writes with the current hasher and verifies a stored value with the first legacy verifier that recognises it exactly; `needsRehash` is then true, so the next correct sign-in stores Argon2id through the existing compare-and-set rehash. A value no verifier recognises is refused after one verify of the current hasher against its dummy hash, the same work as an unknown address.

  The verifiers read bcrypt (`$2a$`, `$2b$`, `$2y$`), scrypt (passlib's PHC form, Django's, and a `<salt>:<key>` hex pair with parameters you give, as Better Auth writes it), PBKDF2 with SHA-256 or SHA-512 (passlib, PHC and Django strings) and an HMAC-peppered form of any of them. Detection is strict: one canonical spelling per value and bounded parameters. bcrypt refuses a password of 72 UTF-8 bytes or more, or with a NUL, because bcrypt cannot tell it from any password with the same first 72 bytes; those users reset. bcrypt reads cost 12 at most by default (`maxCost`) and runs in JavaScript in slices that hand the event loop back, about 0.3 s of CPU per verify at cost 12. PBKDF2 runs on native Web Crypto only: where the runtime refuses the count (Cloudflare's deployed Workers refuse more than 100,000 iterations) the hash is refused rather than computed in JavaScript. scrypt uses the runtime's native `crypto.scrypt` where there is one, else JavaScript. No new dependency. The tests run on Node, Bun, Deno and local workerd; the per-format CPU cost and the Workers limit are in the guide.

  `argon2id()` and the test kit's `plainHasher()` now also have `recognises(hash)`, which `migratingHasher` needs from its current hasher; the new `RecognisingHasher` type describes it.

  </details>

### Docs

- The troubleshooting rows of the result codes now list the audit reasons the source pairs with each code, a re-coded one included, and a test keeps them in step. ([#552](https://github.com/noctcore/auth/pull/552), [docs](https://noctcore.github.io/auth/start/troubleshooting/#result-codes))

  <details><summary>Details</summary>

  A row lists every reason the attack suite's walk of the source pairs with its code, less a reviewed list of pairs no path of the source answers.

  </details>

- The troubleshooting rows no longer name the token and OAuth state reasons a review found no path for under their code, and the reason pairing now follows a failure held in an untyped `const`. ([#558](https://github.com/noctcore/auth/pull/558), [docs](https://noctcore.github.io/auth/start/troubleshooting/#result-codes))

  <details><summary>Details</summary>

  Every row's pairs that the attack suite's walk reads from a declared type were checked against the code. The ones no path answers are left out: `email_revert_`, `grant_` and `reset_lost_race_` with `exhausted` or `mismatch`, `reset_consumed`, `reset_exhausted` and `reset_mismatch` under `invalid_token`, and `state_exhausted` under `oauth_failed`.

  </details>

## 0.17.0 (2026-12-13)

### Behaviour changes and actions needed

- `@noctcore/auth`, `@noctcore/auth-prisma`: Invitations created before 0.6.0 are no longer accepted: the keyed-hash fallback lookup is removed. ([#507](https://github.com/noctcore/auth/pull/507))

  **Behaviour change:** an invitation created before 0.6.0 (stored under an HMAC of the server secret) now answers `invalid_token`, with `unknown_token` in the audit trail, and spends a per-IP hit like any unknown token. An invitation lives at most 30 days from the day it was created, so an app that upgraded to 0.6 on release (2026-11-19) has none left after 2026-12-19. An app still on 0.5.x that upgrades straight to this release loses its pending pre-0.6 invitations at deploy.

  **Action needed:** revoke and invite again for every invitation created before 0.6.0 that is still pending. `previousSecret` no longer covers them: the 0.7.0 notes said it would, and it does not. Invitations created since 0.6.0 are stored as a plain SHA-256 and are not affected.

  <details><summary>Details</summary>

  The comment on the `AuthInvitation` model in the shipped Prisma schema no longer says old rows are accepted. The model itself is unchanged.

  </details>

- `@noctcore/auth`: `emailVerification.kind: 'both'` mails a code and a link in one verification mail; either one verifies, and spending one spends the other. ([#524](https://github.com/noctcore/auth/pull/524), [docs](https://noctcore.github.io/auth/learn/email-verification/))

  **Behaviour change:** the `verify-email` mail event type (`VerifyEmailMail`) is now a stricter union, so code that builds these events itself (test fixtures, template previews, wrapper mailers) must set `code`, `url` or both; an event with neither, or with `code: string | undefined`, no longer compiles, while code that only reads `event.code` and `event.url` is unaffected. The `email.verification_sent` audit event's `data.kind` can now be `'both'`. A plugin that stores token data under the field `paired-code-hmac` through `tokens` is now refused, and the startup errors for `emailVerification.kind` and `linkWithoutSession` name `'both'` as well.

  <details><summary>Details</summary>

  The code and the link are one stored token: filed under the link's SHA-256 with the code's HMAC in its data, so one atomic consume spends both and of a code and a link sent together exactly one verifies. The code keeps its attempt budget (running out of it ends the link too) and nothing the link does adds to it; a resend replaces both; both expire together, 15 minutes by default, the code's lifetime. The code is checked as with `code`, in the signed-in session, and the link as with `link`, `linkWithoutSession` included. `both` needs `urls.verifyEmail`. The `verify-email` mail then carries `code` and `url` together; its type, now exported as `VerifyEmailMail`, is a union of the three shapes, so a mail in `code` mode never has a `url` and one in `link` mode never a `code`. `code` and `link` behave as before.

  </details>

### New

- `@noctcore/auth`: Point the built-in OAuth providers at another base: `baseUrl` and `apiUrl` on `github()` (GitHub Enterprise Server, test stand-ins), `baseUrl` on `discord()` and `issuer` on `google()`. ([#508](https://github.com/noctcore/auth/pull/508), [docs](https://noctcore.github.io/auth/build/github/))

  <details><summary>Details</summary>

  Each base is checked when the provider is created, on the parsed URL: `https:`, or plain `http:` only on a loopback host (`localhost`, `127.0.0.0/8` or `[::1]`), with no user name, password, query, fragment, space or control character. Anything else throws `AuthConfigError`, so a production config cannot send the code exchange or an access token over plain http. A path is kept (an Enterprise Server API lives at `/api/v3`) and trailing slashes are removed. The plugin's HTTP client calls plain http only on the exact loopback origins of the provider in hand: another provider, a discovery document or a custom provider cannot use them.

  The issuer follows the base. Accounts made through an Enterprise Server or a stand-in store its base as their issuer, so they never sign in through the public provider (`issuer_changed`), a callback's `iss` must name the configured base, and a Google stand-in's ID token must carry the configured issuer exactly, without the `accounts.google.com` spelling. `github()` refuses a half-set `baseUrl` and `apiUrl` pair; the two are not checked against each other, so they must name the same instance.

  With none of these options, every endpoint, issuer and API URL is the same as before. An end-to-end suite can drop its `http.fetch` rewrite of the provider hosts and set the base instead.

  </details>

- `@noctcore/auth`: Added the `@noctcore/auth/password-policy` subpath export for browser clients that only need the password policy check. ([#518](https://github.com/noctcore/auth/pull/518), [docs](https://noctcore.github.io/auth/learn/passwords/#check-length-not-composition))

  <details><summary>Details</summary>

  The subpath exports `checkPasswordPolicy`, `DEFAULT_PASSWORD_POLICY`, `normalizePassword`, `PasswordPolicy` and `PasswordPolicyVerdict` in ESM and CommonJS with declarations, without pulling in any server modules or Node built-ins. The root `@noctcore/auth` entry continues to export the same names.

  </details>

- `@noctcore/auth-trpc`: `ctx.auth.setSession` now takes an optional `{ trustedDevice }` second argument to write the two-factor plugin's remembered-device cookie alongside the session, device and CSRF cookies. ([#520](https://github.com/noctcore/auth/pull/520), [docs](https://noctcore.github.io/auth/build/trpc/#two-factor-sign-in-and-remembered-devices))

  <details><summary>Details</summary>

  Mirrors `@noctcore/auth-nextjs` by exporting `SessionToWrite` and `SessionExtras`, accepting only `TrustedDevice | null | undefined` from `@noctcore/auth/two-factor`. Refuses any remembered-device cookie whose name collides with the session, device, CSRF or pre-session cookie with an `AuthConfigError` before writing any cookie, and keeps the one-write-per-request backstop intact.

  </details>

- `@noctcore/auth-nextjs`: `nextAuth.action` and `nextAuth.route` now expose `setCookie(spec)` on their context to write a core `CookieSpec` with its exact attributes. ([#519](https://github.com/noctcore/auth/pull/519), [docs](https://noctcore.github.io/auth/build/nextjs/#link-and-unlink))

  <details><summary>Details</summary>

  Apps starting an OAuth link flow from a Server Action (such as `flows.authorizeLink`) can pass `result.value.cookie` straight to `setCookie` instead of mapping `httpOnly`, `secure`, `sameSite`, `path`, `maxAge` and `__Host-` onto `cookies().set` by hand. As a guard rail against app mistakes (not a security boundary, since an app can always call `cookies().set` itself), `setCookie` refuses malformed names, paths or values and the session, trusted-device, two-factor remembered-device, CSRF and pre-session cookie names with an `AuthConfigError`, so those cookies continue to go through `setSession` or `signOut`.

  </details>

- `@noctcore/auth-drizzle`: `@noctcore/auth-drizzle` ships drizzle-kit snapshots in `migrations/meta`, so a copied migrations folder is one `drizzle-kit generate` can continue from. ([#522](https://github.com/noctcore/auth/pull/522), [docs](https://noctcore.github.io/auth/build/drizzle/))

  <details><summary>Details</summary>

  Copy `migrations/` with its `meta/` folder (`_journal.json`, `0000_snapshot.json`, `0001_snapshot.json`) into a fresh migrations folder. Copying over an existing `drizzle/meta` overwrites the app's own snapshots and journal. The schema file then exports every table the latest snapshot holds, the two OAuth tables included. An app without OAuth that skips `0001_provider_accounts.sql` also removes that journal tag and deletes `0001_snapshot.json`. A schema that leaves a snapshotted table out makes `drizzle-kit generate` write `DROP TABLE ... CASCADE`. The SQL files are unchanged.

  </details>

- `@noctcore/auth`: Added `aesGcmCipher` on the new server-only subpath `@noctcore/auth/cipher`: a tested AES-256-GCM `SecretCipher` for TOTP secrets and provider tokens. ([#525](https://github.com/noctcore/auth/pull/525), [docs](https://noctcore.github.io/auth/build/two-factor/#the-store-and-the-cipher))

  <details><summary>Details</summary>

  It runs on WebCrypto (Node 22 and later, Bun, Deno, edge runtimes) with no new dependency. Every encryption draws a fresh 96-bit IV; every field of the context the plugins pass, the format version and the key id are bound as associated data, so a ciphertext moved to another user, provider, subject or field does not decrypt. The output is `v1.<key id>.<payload>`: new rows use the `current` key and any listed key decrypts, so keys rotate without re-encrypting. Keys are checked when the cipher is built (exactly 32 bytes, as bytes or canonical base64 or base64url text, no repeated or obviously non-random material) and never appear in an error. A secret whose ciphertext would pass the 64 KiB decrypt limit is refused at encrypt. Every refused ciphertext rejects with the same `SecretCipherError`.

  The example kits and the Two-factor guide now use it instead of a hand-written cipher. An app that copied the guide's earlier cipher keeps it working as before; its ciphertexts are in another format, so read them with the old function and write them again with `aesGcmCipher` (the guide shows how).

  </details>

## 0.16.1 (2026-12-09)

### Behaviour changes and actions needed

- `@noctcore/auth-nextjs`: `presenceProxy(...).forward()` now refuses `next-hmr-refresh`, and `route()` and `action()` now throw `AuthConfigError` for an inherited `apiKey`. ([#489](https://github.com/noctcore/auth/pull/489), [docs](https://noctcore.github.io/auth/build/nextjs/))

  **Behaviour change:** `route()` and `action()` now throw `AuthConfigError` at definition for an inherited `apiKey` (including a polluted `Object.prototype.apiKey`), and `forward()` refuses `next-hmr-refresh`.

  <details><summary>Details</summary>

  Added `next-hmr-refresh` to the `presenceProxy(...).forward()` header denylist alongside the other Next.js routing headers, with a test against the installed Next.js `INTERNAL_HEADERS` list to catch future additions. `route(handler, options)` and `action(body, options)` now throw an `AuthConfigError` at definition when `'apiKey' in options` is true for an inherited property or prototype getter instead of silently ignoring it.

  </details>

### Fixes

- `@noctcore/auth-nestjs`: Note in the README that importing `@noctcore/auth-nestjs` from CommonJS under `module: nodenext` needs TypeScript 5.8 or later. ([#491](https://github.com/noctcore/auth/pull/491))

## 0.16.0 (2026-12-09)

### Behaviour changes and actions needed

- `@noctcore/auth-nextjs`: Add `requestMeta()` for Server Components and `presenceProxy(...).forward(request, headers)` for extra request headers such as a nonce CSP. ([#483](https://github.com/noctcore/auth/pull/483), [docs](https://noctcore.github.io/auth/build/nextjs/))

  **Action needed:** `PresenceProxy` is now a callable interface with a required `forward` method rather than a plain function type, so code that annotates its own function as `PresenceProxy` must add `forward` or type it from the value `presenceProxy(...)` returns.

  <details><summary>Details</summary>

  `nextAuth.requestMeta()` builds `RequestMeta` (client IP through the adapter's `trustedHops` rule, user agent and origin) from `next/headers` using the same code path `action()` and `route()` use, and awaits `connection()` so pages calling it render per request. Server Components that call core flows directly (such as `auth.apiKeys.list({ session, meta })`) no longer need a hand-rolled `clientIp` helper.

  `presenceProxy(...).forward(request, requestHeaders)` forwards extra headers on the request passed to Next.js (such as a per-request `Content-Security-Policy` carrying a nonce) without reading or cloning the request body so Server Action POST requests keep working. Redirects and `Set-Cookie` handouts behave unchanged, existing request headers are preserved, and any name on the denylist throws `AuthConfigError` (case-insensitive): `cookie`, `origin`, `sec-fetch-site`, `host`, `authorization`, `forwarded`, `x-real-ip`, `user-agent`, `next-action`, `rsc`, `next-url`, `transfer-encoding`, `connection`, `upgrade`, Next.js 16's `INTERNAL_HEADERS` (`x-middleware-rewrite`, `x-middleware-redirect`, `x-middleware-set-cookie`, `x-middleware-skip`, `x-middleware-override-headers`, `x-middleware-next`, `x-now-route-matches`, `x-matched-path`, `x-nextjs-data`, `x-next-internal-go-token`, `x-nextjs-switchyard-connection`, `x-next-resume-state-length`, `next-resume`), the prefixes `x-forwarded-*`, `x-middleware-*`, `next-router-*` and `content-*` (except `content-security-policy` and `content-security-policy-report-only`), and the configured CSRF header (`csrf.headerName`).

  </details>

- `@noctcore/auth`, `@noctcore/auth-trpc`: Add the `email_unverified` public code for OAuth linking from an unverified account, and export `OAuthFlows` and `oauthFlows(auth)` from `@noctcore/auth/oauth`. ([#481](https://github.com/noctcore/auth/pull/481), [docs](https://noctcore.github.io/auth/learn/account-linking/))

  **Behaviour change:** `auth.oauth.authorizeLink` and the OAuth link callback now answer `email_unverified` instead of `forbidden` when the signed-in account's own address is not verified.

  **Action needed:** `AuthErrorCode` gains `email_unverified`, so exhaustive `Record<AuthErrorCode, ...>` maps and `never` switches need an entry for it, status maps that fall back for unknown codes should map `email_unverified` like `forbidden` (`403`), and clients matching `forbidden` for this refusal should match `email_unverified`. `auth.oauth` is now typed through `OAuthFlows` with `readonly` members, so code assigning to a property on `auth.oauth` (such as `auth.oauth.callback = ...`) no longer compiles.

  <details><summary>Details</summary>

  Both `authorizeLink` and the callback half of a link flow run for a signed-in user with a fresh live session, so telling the caller their own address is unverified leaks no third-party account state and lets a UI prompt them to confirm their address. The `oauth.link_refused` audit row (reason `email_unverified`) is unchanged. Accepting an invitation for an unverified account keeps answering `forbidden`, because `acceptWithoutSession` runs without a session and must not become an enumeration oracle. `@noctcore/auth-trpc` maps `email_unverified` to `FORBIDDEN` in `AUTH_ERROR_TRPC_CODES`.

  `@noctcore/auth/oauth` also exports the `OAuthFlows<A>` and `OAuthCapableAuth<A>` types and the `oauthFlows(auth)` accessor. Apps that install `oauth()` conditionally (for example when provider credentials are optional at startup) can read `oauthFlows(auth)` as `OAuthFlows<A> | null` with session attributes preserved and no type cast.

  </details>

### Fixes

- `@noctcore/auth`, `@noctcore/auth-drizzle`: Document `search_path` setup for custom PostgreSQL schemas in `@noctcore/auth-drizzle` and update the `urls.verifyEmail` JSDoc on `Referrer-Policy`. ([#478](https://github.com/noctcore/auth/pull/478), [docs](https://noctcore.github.io/auth/build/drizzle/))

  <details><summary>Details</summary>

  The `@noctcore/auth-drizzle` README now shows the `node-postgres` and `postgres.js` options for keeping auth tables on a custom schema's `search_path` and notes that `node-postgres` ignores Prisma's `?schema=` URL parameter while `postgres.js` fails to connect with it. The `urls.verifyEmail` JSDoc in `@noctcore/auth` now recommends putting tokens in the fragment with `Referrer-Policy: same-origin` (safe site-wide), or in the path with `Referrer-Policy: no-referrer` on that page only (posting via `fetch`, since site-wide `no-referrer` sends `Origin: null` on plain form posts).

  </details>

## 0.15.2 (2026-12-09)

### Fixes

- `@noctcore/auth-drizzle`, `@noctcore/auth-nestjs`, `@noctcore/auth-trpc`: The package READMEs link the NestJS kit at its new path, `examples/nestjs-drizzle`, where `examples/nestjs` no longer exists. ([#455](https://github.com/noctcore/auth/pull/455), [docs](https://noctcore.github.io/auth/build/nestjs/))

  <details><summary>Details</summary>

  The NestJS kit moved to Drizzle and PostgreSQL only and was renamed. The `@noctcore/auth-drizzle` README now names it as its example app (it named `examples/basic`, which runs on Prisma).

  </details>

- `@noctcore/auth-nextjs`: `@noctcore/auth-nextjs` now loads outside a bundler under the `react-server` condition, as Next.js loads server code: it imports `next/headers.js`. ([#474](https://github.com/noctcore/auth/pull/474))

  <details><summary>Details</summary>

  The adapter imported `next/headers` without an extension. `next` has no `exports` map, so Next.js and bundlers resolved it but Node's ESM loader threw `ERR_MODULE_NOT_FOUND`, for example in a Vitest test that imports your auth module from `node_modules`. Behaviour inside Next.js is unchanged. The adapter depends on `server-only`, which still throws outside the `react-server` condition, so a test or script must set it: `node --conditions=react-server`, or in Vitest 5 `test: { execArgv: ['--conditions=react-server'] }` together with `ssr: { resolve: { externalConditions: ['react-server'] } }`. With those settings a test that imports the adapter loads it without `server.deps.inline`.

  </details>

- `@noctcore/auth-nextjs`: The `@noctcore/auth-nextjs` README links the Next.js kit at its new path, `examples/nextjs-prisma`, where `examples/nextjs` no longer exists. ([#473](https://github.com/noctcore/auth/pull/473), [docs](https://noctcore.github.io/auth/build/nextjs/))

  <details><summary>Details</summary>

  The Next.js kit was renamed after its stack, Next.js with Prisma and Redis, beside the other kits named framework then ORM.

  </details>

### Docs

- A tRPC kit, `examples/trpc-prisma`: a tRPC 11 server on the fetch adapter and a browser client for every flow, with every store on Postgres through Prisma. ([#460](https://github.com/noctcore/auth/pull/460), [docs](https://noctcore.github.io/auth/build/trpc/))

  <details><summary>Details</summary>

  The `@noctcore/auth-trpc` README now links the kit instead of saying there is no tRPC example app.

  </details>

## 0.15.1 (2026-12-08)

### Behaviour changes and actions needed

- `@noctcore/auth`, `@noctcore/auth-nextjs`: An API key route now refuses a scope the API keys plugin does not list, and reads `apiKey` from its own options only. ([#436](https://github.com/noctcore/auth/pull/436))

  **Action needed:** none. Defining `route(handler, { apiKey: { scope } })` with a scope outside the plugin's `scopes` now throws an `AuthConfigError` where it is defined; before, it answered `403` on every request. The scope is copied once at definition, so changing the options object afterwards changes nothing, and an `apiKey` or session option that only exists on `Object.prototype` is no longer read, so a polluted prototype cannot turn a plain route into a key route. `auth.apiKeys` gains a read-only `allowedScopes` list that the route checks against.

### Fixes

- `@noctcore/auth-nestjs`: The README now says a CommonJS project on `module: node16` gets TS1479 and must use `await import()`. ([#433](https://github.com/noctcore/auth/pull/433))

  <details><summary>Details</summary>

  With `module: nodenext` on Node 22.12 or later the package imports as usual.

  </details>

## 0.15.0 (2026-12-08)

### Behaviour changes and actions needed

- `@noctcore/auth`: Opt-in breach check at login (`password.breachCheckAtLogin`), off the response path, with a per-prefix range cache that only this check uses. ([#419](https://github.com/noctcore/auth/pull/419))

  **Behaviour change:** a breach checker that throws now fails open on every path, write time included, like an `unavailable` verdict: the password is accepted, counted and audited, and the log line names the error's class, never its message. Before, the error was thrown out of the sign-up, password change, reset or invitation acceptance.

  **Action needed:** an exhaustive `switch` over `AuthMailEvent['type']` needs a `password-breached` case, and one over audit event types a `password.breached_at_login` case. The marker is one counter-store key per breached account and stored password hash, kept for a year (on Postgres, swept by `deleteExpiredAuthRows`).

  <details><summary>Details</summary>

  With `password.breachCheckAtLogin: true` (it needs `password.breachCheck`), a login that answers with a session or a second-factor challenge runs the same checker again as its last step. A wrong password, an unknown address, or an account the lockout or a hook refuses never reaches it. The check is a background task that first waits for the next macrotask, so it never refuses or slows a sign-in, and even an instant verdict starts its work only after the login has answered. Under a full `background.maxPending` cap it is dropped and logged and that sign-in goes unchecked.

  A breached password still signs in. Every such login writes the new `password.breached_at_login` audit event. The first one per stored password hash in a year sets a counter-store marker (a SHA-256 of the user id and the hash stored after any rehash at that login), runs the new `onBreachedPassword` hooks (`{ userId, email, meta }`) and sends the owner the new `password-breached` mail (with `meta`); when the store refuses the marker, the hooks still run and no mail is sent. An outage is logged with the user id, counted under the new `auth_login_breach_check` metric (label `verdict` only) and written as `password.breach_check_unavailable` with the user id and `data.at: 'login'`.

  `pwnedPasswords()` gains a cache of range answers per five-character prefix (an hour, at most 256 prefixes, the oldest first, keyed on the prefix alone; an unavailable answer is never kept), read and filled only by a check called with `{ cached: true }`, which the core passes only at login. Write-time checks (sign-up, password change, reset, invitation) ask the API as before and never read it, so the cache cannot make their response time say anything about other accounts. A cached answer at login can be up to `cache.ttlMs` old. New options: `cache: { ttlMs, maxEntries }` or `cache: false`, and `clock`. `BreachChecker` takes an optional second argument (`BreachCheckOptions`); an existing checker that ignores it keeps working. A range body over a million characters is read as `unavailable` (`unparsable-body`).

  `Throttle` gains `breachNoticeOnce` for the check at login; it is marked internal, like `windowHit`, `noticeOnce` and `refund`.

  </details>

- `@noctcore/auth`: Daily per-IP budgets for failed sign-ins (`login-daily`) and sign-ups (`register-daily`), enforced by default, and a log-only `mode` for every door rule. ([#410](https://github.com/noctcore/auth/pull/410))

  **Behaviour change:** both daily doors are enforced from this release. Everyone behind one shared address (an office NAT, a school, a mobile carrier's CGNAT, a VPN exit) shares one budget, and once it is spent their sign-ins are answered like a wrong password, correct passwords included, until the window ends. `createAuth` also refuses a key in `throttle.doors` that names no door (a misspelling such as `login_daily` used to be ignored silently, leaving the door at its default), naming the key and listing the doors, and a `login-daily` or `register-daily` window under a minute.

  **Action needed:** if many of your users sign in or sign up from one address, raise `throttle.doors['login-daily'].limit` (and `register-daily`), name the address in `perAddress`, or set `mode: 'log'` and watch the `rate_limit.logged` events before enforcing.

  <details><summary>Details</summary>

  Two new doors count one client IP over a day: `login-daily` (failed sign-ins across every account, 100 per 24 h) and `register-daily` (sign-up attempts, 50 per 24 h). They key on the canonical client IP, an IPv6 address by its /64. Only failures spend `login-daily`: each attempt reserves a slot before the password is checked and a correct password hands it back. A spent budget answers `invalid_credentials` after the same reads and verify as a wrong password, and refuses before the account's own budgets.

  Every door rule now takes `mode`: `'enforce'` (the default) refuses, `'log'` refuses nothing and writes a new `rate_limit.logged` audit event instead (counted in the `auth_event` metric). A door's audit row is now written once per window (a refund and a re-cross in the window's final second can write one more). `perAddress` gives a known address its own limit on the two daily doors.

  Each client IP (each IPv6 /64) that signs in or signs up keeps one counter per daily door for 24 h, plus a marker once its window fills. A failed sign-in makes one more counter call, a successful one three (the reservation, then a read and a decrement to hand it back), a sign-up one, and the attempt that fills a window one more. On Redis the keys expire on their own (keep `maxmemory-policy noeviction`); on Postgres they are `AuthCounter` (Prisma) or `auth_counter` (Drizzle) rows that stay until `deleteExpiredAuthRows` sweeps them, so schedule it.

  `Throttle` gains `windowHit`, `noticeOnce` and `refund`, and the `WindowHit` type, for the core's door limits; they are marked internal, so call `hit` and `peek` from app code.

  </details>

- `@noctcore/auth-nestjs`: `@noctcore/auth-nestjs` is now ES module only: the CommonJS build and its `.d.cts` declarations are gone. ([#425](https://github.com/noctcore/auth/pull/425))

  **Behaviour change:** the package no longer has a `require` export condition and ships no `.cjs` file. `require('@noctcore/auth-nestjs')` works only on a Node version that can `require` an ES module; otherwise load it with `await import('@noctcore/auth-nestjs')`, or stay on the previous version. The CommonJS declarations imported `@nestjs/common` and `@nestjs/core`, which NestJS 12 ships as ES modules only, and that fails under TypeScript `node16` module resolution. The peer range stays `>=11.0.0 <13`.

- `@noctcore/auth`, `@noctcore/auth-nestjs`, `@noctcore/auth-nextjs`, `@noctcore/auth-trpc`: Responses that set a library cookie or read a session are now `Cache-Control: private, no-store` in every adapter (tRPC fetch: via `authResponseMeta`), and app cache headers cannot weaken it. ([#409](https://github.com/noctcore/auth/pull/409), [docs](https://noctcore.github.io/auth/learn/trust-proxy-and-client-ips/#caches-in-front-of-the-app))

  **Behaviour change:** on NestJS and the tRPC Node adapters, a response to a request that carries a session token, or that the adapter writes a cookie to, is `private, no-store` whatever the route, an interceptor, a middleware or tRPC's `responseMeta` sets; on such a response the response's `setHeader` and `appendHeader` ignore `Cache-Control`, `CDN-Cache-Control` (and every `*-CDN-Cache-Control`), `Surrogate-Control`, `X-Accel-Expires`, `Edge-Control` and `Expires`, and `writeHead` drops them. One directive of the app's `Cache-Control` is kept: a `no-transform` (which Nest's `@Sse()` and tRPC's subscription streams send, so a proxy does not buffer the events) makes the value `private, no-store, no-transform`; no other response gets it. The value the Nest token route and `ctx.auth.csrfToken()` set changes from `no-store` to `private, no-store`. A wrapped Next.js Route Handler and the presence proxy now also drop the CDN cache headers a handler set. `authResponseMeta` drops the app's cache headers on every such response, not only on one that handed out a CSRF token, and drops `Expires` too. A response with no session and no cookie keeps the app's rule, so a first visit (which is handed its pre-session and CSRF cookies) is private, and the next one is not.

  **Action needed:** on the tRPC fetch adapter, pass `responseMeta: authResponseMeta(yours)` (or `authResponseMeta()`) to every handler; tRPC builds that response from the headers as they are, so nothing else keeps the header there.

  <details><summary>Details</summary>

  Headers your own Next.js proxy code sets after the presence proxy ran are outside the adapter.

  The core exports the pieces the adapters share: `NO_STORE`, `isCacheHeader`, `markNoStore(headers)` for a fetch `Headers` and `enforceNoStore(res)` for a Node response, which holds the header until the headers go out. `appendSetCookie` now calls `enforceNoStore`, so a Node server of your own that writes cookies with it gets the same guarantee; call `enforceNoStore(res)` yourself on a response answered for a session. `NO_STORE` from `@noctcore/auth-nextjs` is now the core's constant, with the same value. What sits in front of the app (a CDN or reverse proxy that ignores the origin's headers or strips `Set-Cookie`) stays the app's configuration; the Learn page says what to set. Fastify (Nest's Fastify platform) is expected to work through the raw response the same way, but is not tested.

  </details>

- `@noctcore/auth`: Text a database cannot hold (a NUL or a lone UTF-16 surrogate) is now refused before a store write, so a device name with a lone surrogate no longer makes device start throw on PostgreSQL. ([#420](https://github.com/noctcore/auth/pull/420))

  **Behaviour change:** device start answers `invalid_device_name` for a device name with a lone surrogate; API key create answers `invalid_name` for such a name; invitations answer `invalid_scope` or `invalid_payload`, membership answers `invalid_target` or `invalid_role`, and OAuth unlink answers `not_linked` for such a scope, payload, user id, role or provider id. A custom `email.normalize` whose output holds a lone surrogate, a fullwidth at (U+FF20) or a small commercial at (U+FE6B) is refused like the built-in policies refuse them.

  <details><summary>Details</summary>

  PostgreSQL refuses a lone surrogate or a NUL inside `jsonb`, and a NUL in any text, so such a value that reached a write threw instead of being refused: device start did, from a request that needs no session. A user agent is kept as sent, with each NUL or lone surrogate read as U+FFFD, in the session row and in the device login. API key revoke and invitation revoke answer as for an unknown id. A device login's key name and user agent are cut to length without splitting a surrogate pair.

  </details>

### New

- `@noctcore/auth`, `@noctcore/auth-trpc`: `email.domainPolicy` denies email domains (or allows only yours) at every door that brings an address in, and `@noctcore/auth/disposable-domains` ships a list of throwaway mail domains. ([#417](https://github.com/noctcore/auth/pull/417), [docs](https://noctcore.github.io/auth/build/email-domains/))

  <details><summary>Details</summary>

  The policy is `{ allow?, deny? }` lists or a function of the domain answering `'allow'` or `'deny'`. It reads the domain the `email.normalize` policy produced, and its entries go through the same normaliser when `createAuth` starts, and both sides are then compared in one canonical spelling, lowercase punycode without trailing dots, so case never matters, an entry in Unicode matches an address in punycode and the other way round, and an ideographic, fullwidth or halfwidth full stop counts as a dot (a trailing one changes nothing), whatever the normaliser keeps. A domain with no such spelling (the URL parser refuses it or reads it as more than a host, nothing is left once its dots are removed, or a label is empty) is refused by every policy without asking a function, and such an entry is refused at startup. A function gets the domain in that spelling (`xn--bcher-kva.de`, never `bücher.de`). `example.com` matches that domain only; `*.example.com` matches its subdomains at any depth, never the domain itself, by whole labels. `deny` wins over `allow`. A function that throws or answers anything else denies the address, and the error is logged with its class name only.

  It is asked at sign-up, an email change request and its confirm (again, since a function policy can change in between; the refused code or link is spent), creating an invitation, accepting one (with or without a session) and signing up through one (again, since the rule can change after the invitation is sent; a refused invitation is not spent), and when a first OAuth sign-in would create an account. Sign-in, password reset and an OAuth sign-in to an existing account are not asked: an account whose domain is denied later keeps working. Reverting an email change puts the old address back without asking, so takeover recovery is never blocked. `auth.admitsEmail(email)` gives your own doors (admin create, imports) the same decision.

  A refused address is answered with the new public code `email_domain_not_allowed` (reason `email_domain_denied`; `BAD_REQUEST` in the tRPC error map), decided from the domain alone before anything is looked up by the address, so a denied address with an account and one without get the same answer after the same store calls, and sign-up hashes no password for either. The code does reveal which domains are denied. `createAuth` refuses an unknown key, an empty `allow` and an entry the normaliser does not accept as a domain.

  `@noctcore/auth/disposable-domains` is a separate entry point, so an app that does not import it carries none of it, and nothing is fetched at runtime. `disposableDomainRules` is each domain and its `*.` rule, ready for `deny`; `disposableDomains` is the plain list and `disposableDomainsSource` its origin: the disposable-email-domains blocklist (CC0 1.0), 10,829 domains at commit `dca9932` of 2026-12-07. The entry adds about 159 KB to each of its ESM and CommonJS builds (about 63 KB gzipped) and ships without source maps. The plugin context gains `admitsDomain` and `parseNewEmail`.

  </details>

- `@noctcore/auth-nextjs`: API key routes: `route(handler, { apiKey: { scope } })` serves a script, a CLI or a bot that sends an API key in the `Authorization` header and no `Origin`. ([#427](https://github.com/noctcore/auth/pull/427))

  <details><summary>Details</summary>

  Such a route skips the Origin and CSRF check and reads no session: it never calls `readSessionToken`, `readDeviceToken` or `validateRequest`, sets no cookie and hands out no CSRF token, so a cookie gets a request nothing there. The key is checked by the API keys plugin's own `verify` and then `requireScope` for the route's scope, so the plugin's rules hold (the header only, the expiry, the failure windows, `permits` for the owner now). A request with both a session cookie and a key acts for the key's owner. Every method needs the key. The body gets `{ apiKey, meta }`: the verified key (which `auth.apiKeys.requireScope` takes for further scopes) and the request meta, with no session writer.

  A refusal carries the plugin's public code alone, never the reason: `401 invalid_token` with `WWW-Authenticate: Bearer`, `403 forbidden`, `429 rate_limited` with `Retry-After`, or `500 internal` when a store throws (logged by the error's name only). Every response is `Cache-Control: private, no-store`, as on the other routes.

  Defining one throws an `AuthConfigError` when `scope` is missing or empty, when `session`, `csrf`, `role`, `freshAuth` or `allowEnrollment` sits beside `apiKey`, or when `createAuth` has no `apiKeys` plugin; `apiKey` on a Server Action throws too. Without `apiKey`, `route()` behaves as before.

  The new exported types are `ApiKeyContext`, `ApiKeyRouteOptions`, `ApiKeyRefusalCode` and `NextApiKeyFlows`. `NextAuthCore` gains an optional `apiKeys` (any `createAuth` result fits, with or without the plugin), and `EntryOptions` an `apiKey?: undefined`, so the compiler refuses the mixed options.

  </details>

### Fixes

- `@noctcore/auth-nextjs`: The declarations import `next/server.js`, so they resolve under TypeScript `node16` and `nodenext` module resolution. ([#425](https://github.com/noctcore/auth/pull/425))

  <details><summary>Details</summary>

  Next.js ships no `exports` map, so an ES module consumer under `node16` or `nodenext` cannot resolve `next/server` without the extension, and the adapter's `.d.ts` failed to compile there. The specifier `next/server.js` resolves under `node16`, `nodenext` and `bundler`.

  </details>

- `@noctcore/auth`: The `CounterStore` conformance cases for the window end no longer fail on a slow machine. ([#407](https://github.com/noctcore/auth/pull/407))

  <details><summary>Details</summary>

  The "never extends the window" and decrement cases compared two `resetAt` values within a fixed 150 ms, which a stalled call could exceed on a loaded runner. They now measure the call time and compare against it. A store that moves the window end on a hit still fails whatever the call speed: a run is judged only when the call time plus the 2 ms of whole-millisecond truncation is below the wait between the calls, otherwise it waits longer and measures again, then fails instead of passing unchecked.

  </details>

- `@noctcore/auth`: A membership `invalid_target` audit row and the password reset job's user agent now replace a lone surrogate or NUL with U+FFFD, so a JSON audit sink or job queue does not throw on them. ([#424](https://github.com/noctcore/auth/pull/424))

  <details><summary>Details</summary>

  The membership refusal row for a scope or target id the plugin cannot store carried that text as sent, so an app's jsonb audit sink could throw and lose the row. `requestPasswordReset` handed `meta.userAgent` to `passwordReset.enqueue` unchanged; it now goes through the same replacement as session rows and device logins, and a valid emoji is left as sent. The docs list the `invalid_scope`, `invalid_payload` and `invalid_target` refusals and say a device name with a lone surrogate is refused.

  A scope or user id that is not a string is still refused with a typed `invalid_target` failure, never an exception, and its audit row records it as `[non-string]`. A non-string user agent is left out of the reset job.

  A non-string user agent in a hand-built request meta is stored as an empty one by sessions and device logins, as it is in the reset job, instead of throwing.

  </details>

## 0.14.0 (2026-12-08)

### Behaviour changes and actions needed

- `@noctcore/auth`, `@noctcore/auth-trpc`: Per-IP rate limits now count one canonical address, and group IPv6 by a /64 (`throttle.ipv6Prefix`), so respelling an address or rotating inside one network no longer gives a fresh budget. ([#389](https://github.com/noctcore/auth/pull/389), [docs](https://noctcore.github.io/auth/reference/configuration/#per-ip-keys))

  **Behaviour change:** per-IP counter keys change spelling, so every per-IP counter (the door limits keyed by IP, the lockout's `perAccountIp`, the plugins' per-IP windows and the tRPC adapter's `rateLimited` for an anonymous caller) starts from zero once on upgrade. Account locks, the permanent tier and every per-account, per-user and per-address counter are keyed as before and carry over unchanged. IPv6 callers inside one /64 now share one per-IP budget, the lockout's `perAccountIp` included: a correct password from one address in a /64 clears that budget for every address in it, so another caller in the same /64 guessing at that account gets its `perAccountIp` slots back; the account-wide `perAccount` budget still bounds that guessing.

  <details><summary>Details</summary>

  Every per-IP key used the client address exactly as written: `::1` and `0:0:0:0:0:0:0:1`, `::ffff:203.0.113.9` and `203.0.113.9`, and every address of one IPv6 /64 (the usual allocation of one home line or server) each got a budget of their own, which opened the doors limited only per IP (register, the reset request, the OAuth callback and the API key window). Password and code guessing stayed bounded by the per-account budgets.

  Keys now use the canonical form: IPv4 in dotted decimal, an IPv4-mapped address as the IPv4 address, any other IPv6 address in RFC 5952 form with its zone id dropped and cut to its first `throttle.ipv6Prefix` bits (64 by default, a whole number from 32 to 128, checked at startup). Text that is not an address is keyed on its hash, apart from every address. Audit rows, session records, the session list and `maskIp` keep the full address. `rateLimitIpKey` and `canonicalIp` are exported for an app's own per-IP limits, and `auth.context.throttle.ipKey` applies the configured prefix.

  </details>

### Fixes

- `@noctcore/auth`, `@noctcore/auth-drizzle`, `@noctcore/auth-nestjs`, `@noctcore/auth-nextjs`, `@noctcore/auth-prisma`, `@noctcore/auth-redis`, `@noctcore/auth-trpc`: The package READMEs now describe the OAuth and OIDC, API keys and device-code plugins, every shipped store and the public error codes of the OAuth plugin. ([#346](https://github.com/noctcore/auth/pull/346))

- `@noctcore/auth-redis`: The auth-redis README now names Drizzle as a shipped store for OAuth provider accounts. ([#351](https://github.com/noctcore/auth/pull/351))

### Docs

- The core's suites now run in CI on Bun, Deno and Cloudflare workerd, with a new runtime support page. ([#393](https://github.com/noctcore/auth/pull/393), [docs](https://noctcore.github.io/auth/start/runtime-support/))

  <details><summary>Details</summary>

  No code changed. On Cloudflare Workers the OAuth plugin needs the `fetch_redirect_error` compatibility flag, because its HTTP client sends `redirect: 'error'`; the page says how to set it.

  </details>

## 0.13.0 (2026-12-07)

### Behaviour changes and actions needed

- `@noctcore/auth`: Every hook that gets a user or a session now gets a frozen view of it, the flow uses that view for everything after the hooks, and the session is minted from copies no hook can write. ([#264](https://github.com/noctcore/auth/pull/264), [docs](https://noctcore.github.io/auth/reference/configuration/#what-the-hooks-do))

  **Behaviour change:** the hooks `sessionAttributes`, `beforeSessionCreate`, `loginChallenge`, `beforePasswordResetRequest`, `passwordResetRequirements`, `beforePasswordReset`, `beforePasswordChange`, `beforeEmailChange` and `afterRegister`, the invitations `onAccept` callback (on both the sign-up and the existing-account path), and the two-factor `required` and `enforcement` callbacks (at issue and in every live check: validation, the sweep and management), get a frozen view of the user, not your object; `beforePasswordChange`, `beforeEmailChange`, `onSessionValidate` and `sessionStanding` get a frozen view of the session; `beforeSessionCreate` also gets frozen copies of `meta`, `attributes` and `reissueOf`. A write to any of them now throws a `TypeError` (in strict code, which modules are) and fails the flow, where it used to reach the write, the mail or the session. The view keeps the prototype and copies every own field (string and symbol keys, enumerable or not) once as read-only data, plain objects and arrays among them deep and frozen, with the user's `id` and `email` pinned over any getter. Shared with your object and still writable: class instances among the fields (a Date, a Map, a library's object), objects of another realm, and Map and Set entries, typed array bytes and a Date's time anywhere in it. An array subclass becomes a plain array. Private class fields (`#field`) are not copied, so a user class whose getters or methods read one throws on the view and every sign-in of such a user fails. A user whose `id` is not a string, whose plain data is nested deeper than 64 levels, or with an own field whose getter throws, is refused (`user_id_not_text`, `user_too_deep`, `user_not_readable`, logged and audited; a password login answers it as a wrong password, and a two-factor policy is not called and the answer is required). A sign-up whose created user is refused this way leaves the account the store created, unverified and with no session (the user store has no delete), and that account's sign-ins are refused the same way. A session nested that deep, or with a getter that throws, is refused the same way (`session_too_deep`, `session_not_readable`, logged and audited): at issue, so it is never minted (session attributes nested that deep from a `sessionAttributes` hook refuse the issue), and on validation, where it is revoked (`session.revoked`, answered `session_expired`) when an `onSessionValidate` or `sessionStanding` hook is registered. With neither registered, validation copies nothing. The `onSessionValidate` and `sessionStanding` contexts, and the session `beforePasswordChange` and `beforeEmailChange` get, are typed with read-only attributes. Session attributes are now copied with the structured clone after your schema: a value it cannot copy (a function) refuses the issue as `session_attributes_not_cloneable` (`invalid_credentials` on a password login, `forbidden` elsewhere) with its own log line, and a class instance is kept as its plain fields, without its prototype or `toJSON`, so the Redis session store now writes those fields rather than what `toJSON` returned. A re-issue of a session a store hands back with a value the clone cannot copy is refused as `forbidden` (`reissued_session_not_cloneable`) instead of throwing.

  **Action needed:** set attributes in a `sessionAttributes` hook, not in `beforeSessionCreate`, and write to no user or session a hook is handed; keep session attributes to plain data (the stores persist them as JSON); give a user class plain own fields rather than private ones; a hook or a two-factor `required` or `enforcement` policy that must trust a value a class instance on the user holds reads it from your own store, and a policy treats a missing value as required.

  <details><summary>Details</summary>

  Hooks used to share the objects the flow went on to use. A hook ordered after the two-factor plugin could write `twoFactorStanding` after the plugin checked it, a hook ordered before it could swap `issue` so another issue's stamp passed, a hook that kept a reference could write after every check, and two hooks around the plugin could point `user.id`, or the nested object a getter-backed `id` reads, at a factorless account for the check and back for the mint, the password reset, the password change or the email change. An earlier hook could also empty a field the app's policy reads, a `loginChallenge` or `afterRegister` hook could point the session at another account, a `beforePasswordResetRequest` hook could send the reset mail to another address, and an `onSessionValidate` hook could change the session `validateRequest` answers with. Under `enforcementStanding: 'at-issue'`, or for a user with a confirmed factor, several of these skipped the second factor. In the same way, a hook ordered before the plugin could backdate `reissueOf.createdAt` to get an app's own re-issue past the enrollment window, or widen the remember-me the new session carries over. The `beforeSessionCreate` context's fields are now typed read-only. Writing to what a hook is handed was never documented.

  </details>

- `@noctcore/auth`: The frozen hook views pin credential getters, refuse a throwing field before any write, and count shared plain data at its deepest path. ([#303](https://github.com/noctcore/auth/pull/303), [docs](https://noctcore.github.io/auth/reference/configuration/#what-the-hooks-do))

  **Behaviour change:** session attributes holding one plain object on both a shallow and a deep path are now refused at issue (`session_too_deep`, answered `invalid_credentials` on a password login) when its deepest level, counted from the deep path, is beyond 64 levels. The JSON session stores write such an object out on every path, so before this the session was minted and then revoked on its first validation with an `onSessionValidate` or `sessionStanding` hook. The rule is for sessions only: a user is never serialised, so shared plain data in a user still counts at the depth it is first reached, and the back reference of a cycle counts for neither. Email verification now takes the frozen view of the stored user before it marks the address verified, so a user it cannot view is refused there, the link spent, with an `email.verification_failed` row: `verification_user_not_readable` for a field whose getter throws, `verification_user_too_deep` and `verification_user_id_not_text` for the other two. Before, a field that throws made the verification throw after the write and the revocation when the request carried a live session, and without one the verification finished; a user too deep or without a text id was refused only when a live session was re-issued, after the write, and otherwise verified.

  **Action needed:** keep session attributes to plain data without the same object nested at very different depths, or flatten it.

  <details><summary>Details</summary>

  The user handed to the hooks after a login, a password reset request or a password change now reads each own field once on the store's object and pins the answer, so a getter that reads a hidden field or a private class field answers as it does on your object. An own getter of yours that derives a value from the password hash answers with its real value too: only the `passwordHash` field is left out, and what else your store object exposes about the hash is yours to decide. A getter that throws still refuses the user. The invitation sign-up takes the frozen view of the created user before it reads anything else on it, so a field that throws refuses the sign-up (`user_not_readable`, with the account's `userId` on the `invitation.refused` row when it reads as text) instead of throwing after the invitation is spent, and it issues the session from that same view. A sign-up refused after the store created the account now carries the account's `userId` in its log line and its `register.refused` audit row, when the id reads as text.

  </details>

- `@noctcore/auth`, `@noctcore/auth-prisma`, `@noctcore/auth-trpc`: Sign-in and account linking through identity providers: a new `@noctcore/auth/oauth` plugin with generic OpenID Connect, and a Prisma store for provider accounts. ([#296](https://github.com/noctcore/auth/pull/296), [docs](https://noctcore.github.io/auth/build/oidc/))

  **Behaviour change:** `UserStore.create` may now be called with `passwordHash: null`, for an account made by a provider sign-in. A user store of your own must accept it when you use the OAuth plugin; the Prisma store already does with a nullable column. `AuthMailEvent` gains the `provider-linked` kind, so a mailer with an exhaustive switch over the kinds needs a case for it. `SecretCipher` now receives a `SecretCipherContext`, which carries the provider, the subject and the field when it seals provider tokens. `revokeAllSessions` on the plugin context, and the core flows that call it, can now throw for the reasons `password-reset`, `email-reverted`, `password-change` and `revoke-all`: when a `secureAccount` hook fails, the error is thrown after every session is revoked. Without a `secureAccount` hook (no OAuth plugin), nothing changes. The core's reset, revert, password change and sign-out everywhere still void their tokens when it throws.

  **Action needed:** to use the plugin with Prisma, copy the `AuthProviderAccount` and `AuthProviderAccountOwner` models (including the `issuer` column) from `@noctcore/auth-prisma/prisma/auth.prisma` and migrate. A provider account store of your own must store `issuer` and implement `unlinkAll`. Apps that do not use the plugin need nothing beyond the new mail case. A provider account store of your own also takes `subject` on `unlink`, and removes nothing when the account is another subject's. A flow or plugin of yours that calls `revokeAllSessions` with one of those four reasons puts every step after it (voiding tokens, an audit row, a mail) in `finally`, so a failing `secureAccount` hook cannot skip a step that keeps an intruder out. An app with an HTTP route around sign-out everywhere, reset, revert or password change handles the thrown error like any store failure.

  <details><summary>Details</summary>

  `oauth({ store, providers })` adds `authorize`, `authorizeLink`, `callback`, `unlink`, `accounts` and `providerTokens` under `auth.oauth`, and no routes. `oidc({ issuer, clientId, redirectUri })` connects any OpenID Connect provider: discovery over https with a timeout, a size cap and a bounded cache, an exact issuer match, PKCE S256 on every flow, a single-use state in a `__Host-` cookie, and ID tokens verified against the key set (signature, `iss`, `aud`, `exp` and the nonce; `RS256` only by default). Named providers implement the same `OAuthProvider` interface, including ones without an ID token.

  Accounts are keyed on the provider's subject. A provider sign-in links to an existing account only when the provider vouches for the address, the account's own address is verified and it has no second factor; an unvouched address neither links nor creates an account. Linking from a session needs fresh authentication, and a passwordless account cannot unlink its last provider. A link that adds a sign-in method to an account that had one mails its owner (`provider-linked`). A password reset or the revert of an email change removes every provider link, and so do a password change and signing out everywhere for an account with a password, so a provider an intruder linked does not outlive the owner taking the account back. Each callback hands its hooks, the link, the mail and the session one frozen view of the user. Each account stores its provider's issuer, and a sign-in after the issuer changed is refused. Provider tokens are kept only when you pass a `SecretCipher`, sealed to the user, the provider, the subject and the field, so a ciphertext moved to another row or field does not open. See [Account linking](/auth/learn/account-linking/).

  The core gains what the plugin signs in through: the `secondFactorActive` hook (the two-factor plugin answers it), the `secureAccount` hook (run before and after the sessions are revoked on a password reset, an email revert, a password change and a sign-out everywhere; a hook that throws still lets the sessions go, then fails the flow), `readOnlyUser` on the plugin context, the `oauth` session issue path, `refuseBeforeChallenge` on the plugin context, the public codes `oauth_failed`, `oauth_link_required`, `oauth_account_in_use` and `last_sign_in_method` (mapped by the tRPC adapter), and the `oauth.*` audit events. `@noctcore/auth-prisma` adds `PrismaProviderAccountStore`, and `@noctcore/auth/testing` adds `MemoryProviderAccountStore` and `providerAccountStoreConformance` for your own store (`unlinkAll` removes every provider account of a user; call it when you delete one). The plugin's OAuth client library, arctic, is bundled, so the package still has no runtime dependencies; your dependency audit cannot see it, and its advisories are tracked and shipped as `@noctcore/auth` releases.

  </details>

- `@noctcore/auth`: Google, GitHub and Discord providers for the OAuth plugin: `google()`, `github()` and `discord()` from `@noctcore/auth/oauth`, each on the plugin's state, PKCE S256, `redirect_uri` and linking rules. ([#308](https://github.com/noctcore/auth/pull/308), [docs](https://noctcore.github.io/auth/build/oidc/#named-providers))

  **Action needed:** an `OAuthHttp` you build yourself (a test double for a provider of your own) adds `getJsonList`, which reads a JSON array under the same rules as `getJson`. Apps that use the client the plugin hands a provider need nothing.

  <details><summary>Details</summary>

  Each named provider supplies only its endpoints and who signed in; the plugin's checks run on top, unchanged, so no provider can skip or loosen them. `google()` is the OpenID Connect provider at `https://accounts.google.com`: the ID token is verified as for `oidc()`, the subject is its `sub`, and the address links only when `email_verified` is `true`. Both issuer spellings Google documents in ID tokens are accepted, each exactly. `github()` has no ID token: the subject is the numeric user id from `/user`, and the address comes only from the primary entry of `/user/emails` (scope `user:email`), vouched only when that entry is verified; the profile address and a verified address that is not the primary one are never used. `discord()` takes the user id from `/users/@me` and vouches for the address only when `verified` is `true`, and requires `iss=https://discord.com` on every callback. An `iss` on a GitHub callback must be `https://github.com`.

  The providers do not limit Google sign-in to one Workspace domain (`hd`), do not reach GitHub Enterprise hosts, and do not refresh provider tokens. Each provider has a setup page (app registration, scopes, the redirect URI): [Google](/auth/build/google/), [GitHub](/auth/build/github/), [Discord](/auth/build/discord/). The attack suite adds three tests for the named providers: an unvouched address at each provider, a changed provider address, and an identity keyed on the address or the login instead of the provider id.

  </details>

- `@noctcore/auth`, `@noctcore/auth-prisma`: `@noctcore/auth-prisma` adds `PrismaSessionStore` and `PrismaCounterStore`, so a project with PostgreSQL and no Redis can keep sessions and rate-limit counters there. ([#293](https://github.com/noctcore/auth/pull/293), [docs](https://noctcore.github.io/auth/build/without-redis/))

  **Action needed:** to use them, copy the new `AuthSession`, `AuthSessionEpoch` and `AuthCounter` models from `prisma/auth.prisma` into your schema (new tables only), migrate, and schedule `deleteExpiredAuthRows`. Apps that keep sessions and counters in Redis need nothing.

  <details><summary>Details</summary>

  Both stores pass the session and counter conformance suites against a real PostgreSQL. Only the SHA-256 of a session token is stored, and every validity check compares a row's `validUntil` with the database's `now()`. `create` runs at READ COMMITTED under a lock on the user's epoch row: it writes nothing for a session on an old epoch (the epoch fence in the same write) and evicts the oldest live sessions beyond `session.maxPerUser`, so racing sign-ins never leave one over the cap. `touch` is a guarded update on a live row of the current epoch, never an upsert. A counter increment arms its window with the first hit in the same statement, every counter row has an end, and a failed statement rejects so the throttle fails closed. `deleteExpiredAuthRows` deletes in batches on the `validUntil` index and never a live row: its expiry test is on each `DELETE` itself, so a counter a concurrent increment restarted while the cleanup waited for its row is kept.

  In `@noctcore/auth`, `SessionStore.create` now receives `{ maxPerUser }` and may return `{ evicted, fenced? }`: the sessions it deleted to stay within the cap, and whether it wrote nothing because the epoch moved. The session manager reports those evictions with its own, also on a sign-in the epoch fence then refuses (the `epoch_fence` mint result now carries `evicted`, and `onSessionsRevoked` hears of them with reason `evicted`). The `adoptLegacySessions` wrapper passes the options and the answer through. Stores that return nothing work as before. The `SessionCreateOptions` and `SessionCreateResult` types are exported.

  </details>

- `@noctcore/auth`, `@noctcore/auth-drizzle`, `@noctcore/auth-prisma`: Password reset links, codes and tickets are now bound to the address they were mailed to, and refused once the account has left it. ([#314](https://github.com/noctcore/auth/pull/314), [docs](https://noctcore.github.io/auth/learn/password-reset/))

  **Behaviour change:** a reset link, code or ticket is refused with `invalid_token` (audited on `password.reset_failed` or `password.reset_code_failed` with the reason `address_changed`) once the account names another address than the one it was mailed to, for example when a user changes their email and then opens a reset link they asked for before. Links, codes and tickets issued before this release name no address and are refused too (reason `address_missing`): users who hold one ask for a new reset. They live an hour at most by default (a code 15 minutes, a ticket 10 minutes). A reset also writes the new password only while the stored password hash is still the one it read before spending its link and the stored email is still the address the link was mailed to: when the password was removed or the address moved in between, the reset answers `invalid_token` with the reason `reset_write_refused`, the link is spent and the account's other reset tokens are voided, and the user asks for a new link. When only the hash changed at the same address (a sign-in rehashed it in the same moment), the reset writes once more over the new hash. `changePassword` now writes the same way, over the hash it verified and the address the account had: when an email revert (or another write that removed the password or moved the account) lands while it hashes, the change answers `session_expired` with the reason `write_refused` (it was `user_missing`) and writes a `password.change_failed` row with that reason. When only the hash changed at the same address, the change writes once more only while the current password it was given still verifies against the new hash (a sign-in rehash); a password the owner changed in the meantime stands, and the change is refused.

  **Action needed:** a custom `UserStore` should honour the new optional `email` field of `setPasswordHash` options: write only while the stored email equals it, in the same statement as the `expected` check. A store that ignores it still compiles and works, but loses the guard that stops a reset from setting a password on an account an email revert has just moved back. `PrismaUserStore`, `DrizzleUserStore` and the in-memory store implement it, and the user store conformance suite checks it. Both writes pass back the email exactly as the store returned it, so compare it with the stored value as is: a custom store that normalizes it (trims or lowercases) before comparing, or returns emails in another form than it stores them, refuses every password reset (`reset_write_refused`) and change (`write_refused`) on legacy rows whose email was never normalized, until those rows are normalized.

  <details><summary>Details</summary>

  An email revert removed the password, then ended the sessions and ran the `secureAccount` hooks, and only then voided the reset tokens. A reset link redeemed in that window wrote a new password after the revert had removed it, and the revert still answered ok; on a retry of a revert whose token sweep had failed, an intruder could still hold such a link. Voiding earlier cannot close this alone: a reset job that looked the account up at the intruder's address before the revert can mint its link after every sweep, even after the revert finished, and mail it to the intruder. The address binding refuses such a link whenever it was minted, and the guarded write makes a reset that passed its checks before the revert fail when the revert's write lands first, including on an account with no password, where the hash alone cannot show the revert. The revert also voids the tokens before its address write now, as defence in depth: a sweep that fails there stops the run before the write, and the unspent link runs it again, and a run that loses every race and answers `email_revert_stale` has still voided them. A password change the intruder started before the revert used to write its hash unconditionally, after the revert, and re-issue the intruder's session; it is now refused by the same guarded write. A revert refused because the old address is taken keeps the intruder's address, so the address guard cannot help there: the revert now writes the lockout before it removes the password, so a reset checked after it is refused; one checked before it can still set a password around the removal, and the lockout then refuses any sign-in and session re-issue with it, and a finished revert removes it. When the removal throws or loses every race after the lockout, the revert now ends the sessions and stretches the link to the lockout's expiry, so clicking it again repeats the removal; support who clear a lockout by hand should remove the password first (Build: Email change).

  </details>

- `@noctcore/auth`, `@noctcore/auth-nestjs`, `@noctcore/auth-nextjs`, `@noctcore/auth-trpc`: A sign-out whose session delete fails now fences the session with an epoch bump, and the adapters clear the cookies even when `logout` throws. ([#319](https://github.com/noctcore/auth/pull/319), [docs](https://noctcore.github.io/auth/learn/sessions-and-expiry/#signing-out-fails-closed))

  **Behaviour change:** when the session store cannot delete a live session on `logout`, the user's revocation epoch is bumped instead. That signs out every session of the user, not only the current one, and like any epoch bump it also voids the two-factor trusted devices, the lockout device tokens and any two-factor challenge in flight, so the user passes the second factor again on every device (the trusted-device rows are kept, as on a plain sign-out, but no longer match the epoch). The `logout` audit event then carries `fenced: true`, a `sessions.revoked` event with reason `logout` follows, and `onSessionsRevoked` lists every session the fence ended. Before, `logout` threw and the session stayed valid. Separately, `SessionCookies.signOut` (NestJS), `ctx.auth.signOut` (tRPC) and `signOut` (Next.js) now write the blank session cookie and a fresh pre-session with its CSRF cookie even when `auth.logout` throws, then rethrow. The Next.js `action()` and `route()` wrappers answer that error with `internal` (a 500 from a route), carrying the cleared cookies.

  **Action needed:** the plugin `SessionAccess` type gains a required `endToken`; a hand-built `SessionAccess` (a test mock, say) must add it, for example delegating to `revokeToken`.

  <details><summary>Details</summary>

  The row is read again after the failed delete, and only a row whose epoch already differs from the user's is not fenced (behind is dead; ahead is refused now and a bump could not end it), so a dead token whose row keeps failing to delete cannot be replayed to sign the owner out again. Idle, expired and corrupt rows are fenced, since each instance judges those on its own clock and schema; that costs one bump at most, as the row is behind the epoch afterwards. `logout` throws only when the epoch write fails as well; the session then stays valid, and both failures are logged with the user id and the error's name and code only. Validation, the session list and the per-user cap now treat a row they cannot delete as refused instead of failing the request. `SessionManager` and `SessionAccess` gain `endToken`, which answers the ended session, whether it was fenced, and every session id the call ended; `revokeToken` fences the same way but reports only the one session.

  </details>

- `@noctcore/auth`: An email revert that loses every race after its lockout now throws when it cannot end the account's sessions, instead of answering `email_revert_stale`. ([#324](https://github.com/noctcore/auth/pull/324), [docs](https://noctcore.github.io/auth/build/email-change/))

  **Behaviour change:** `revertEmailChange` can now throw on that stale locked-out path where it used to answer `invalid_token`; handle it like any store failure (show an error and let the owner open the link again).

  <details><summary>Details</summary>

  Before, a revert refused because the old address is taken, whose password removal then lost every race, tried to end the sessions, logged a failure (a session store error or a `secureAccount` hook that threw) and still answered `invalid_token`, so the owner had no sign that the intruder's sessions might still be live. Now the `email.change_revert_failed` row is written as before (with `review: true`), the lockout stays, the revert link is still stretched to the lockout's expiry and left unspent, and then the error is thrown: the owner sees a failure and clicks the link again, which tries the removal and the revocation once more. A revert that finds the account gone after writing its lockout (a lagging replica can show that while the account still exists) now also ends the sessions and stretches the link before it answers `user_missing`.

  </details>

### New

- `@noctcore/auth`, `@noctcore/auth-prisma`: API keys for bots, scripts and CLIs: the `apiKeys` plugin from `@noctcore/auth/api-keys`, with `PrismaApiKeyStore` in `@noctcore/auth-prisma`. ([#298](https://github.com/noctcore/auth/pull/298), [docs](https://noctcore.github.io/auth/learn/api-keys/))

  <details><summary>Details</summary>

  A key reads `<prefix>_<key id>_<secret>`. The prefix is your own name for your keys, so secret scanners can find a leaked one. The id is public, and the secret is 256 random bits stored only as its SHA-256 and shown once, in the answer to `create`.

  Creating a key needs a live, freshly authenticated session and the second factor. Scopes come from your allowlist, and `permits` caps them at what the owner may do, at creation and again on every `requireScope`, so a demoted owner's keys lose what the owner lost. `isActive` is required: your check for a disabled account (the same one your own hooks use), or `'no-disabled-accounts'` when your app never disables one. Key routes must be exempt from the adapters' CSRF check, and an exempt route must never fall back to the session cookie. Every key expires (`maxTtl`, 365 days by default); a key without an expiry needs `allowNonExpiring: 'keys-never-expire'`. Keys are read only from the `Authorization` header, and a key found in the query string, the URL path or a cookie refuses the request before the failure windows, and its audit row names the key as exposed only when the whole key matches (on Node, pass `req.headersDistinct` so a doubled header is caught). Failed verifications are throttled per IP and per key id and fail closed; a full key window refuses only wrong secrets, so a public key id cannot lock its owner out. An unknown key id and a wrong secret get the same answer after the same work. Revoking takes effect on the next request. The `revokeWithSessions` reasons revoke every key of the user together with the sessions.

  For a device-code login, `authorizeCreation` runs every check of `create` and returns a one-time grant tied to the approving session, which `createFromGrant` spends once, checking that session, its two-factor standing and the owner again. A password reset, an email revert and a provider link taken back after a race (`revokeWithSessions` defaults to `['email-reverted', 'password-reset', 'oauth-link-raced']`) revoke every key of the user, so a forgotten-password reset ends CI keys too; pass the list without `'password-reset'` to keep them. A raced link is revoked the same way when the owner's own linking races their own sign-out everywhere: rare, and it costs them their keys. A refused second factor never spends the per-user create budget; those refusals have a window of their own. A `revokeWithSessions` reason through which the owner takes the account back revokes the keys in the `secureAccount` step, before and after the sessions go, and a key store failure there fails the flow. For a secret scanner's alert endpoint, `revokeLeaked` revokes a reported key only when its id and secret both match.

  The core gains a `beforeSensitiveAction` hook, which the two-factor plugin answers with its step-up check (a step-up in the session or a code with the request); an app that asks its own second factor through `beforePasswordChange` should add the same check there, and the plugin warns at startup when it sees one hook without the other, and `throttle.peek`, which reads a window without counting. `@noctcore/auth/testing` adds `MemoryApiKeyStore` and `apiKeyStoreConformance`. To use the Prisma store, copy the `AuthApiKey` model from `prisma/auth.prisma` and migrate.

  </details>

- `@noctcore/auth`: Device-code login for CLIs and TVs: the `deviceCode` plugin from `@noctcore/auth/device-code` signs a device in through a browser where the user is already signed in. ([#316](https://github.com/noctcore/auth/pull/316), [docs](https://noctcore.github.io/auth/learn/device-codes/))

  <details><summary>Details</summary>

  The device starts a login and gets a device code, a user code, the verification URI, the expiry and the poll interval. The user opens the URI, types the user code and approves or denies on a screen that shows the client, the device name the device claimed, the scopes and where the login started (IP, user agent and, with `locate`, a rough location), and approving needs an explicit "I started this on my device" confirmation. The device polls and gets `authorization_pending`, `slow_down`, `access_denied`, `expired_token` or the credential: a session, or an API key through the `apiKeys` plugin, as the app chooses.

  The device code is 256 random bits bound to its client and stored only as a hash; the user code is 9 characters from an alphabet without look-alikes (about 44.6 bits), stored only as an HMAC under the server secret. Codes live at most 15 minutes (10 by default) and every step is single use: the decision consumes the user code atomically, so approve and deny racing decide once, and the poll that takes the approval consumes it, so a replayed device code gets `expired_token`. Lookups and approvals are throttled per user and per IP before the code is compared, and site-wide (`approvalsSiteWide`, 3000 per 15 minutes, with one `rate_limit.exceeded` row when the window first refuses), and starts are throttled per IP before anything else. Polling faster than the interval answers `slow_down` and adds 5 seconds; after 3 of those the login ends with `access_denied`. Approving needs a live, freshly authenticated session and the second factor, scopes are fixed at start and closed by default, and the credential is minted only at the poll, only while the approving session is still live, and never reaches the browser. A login whose client was removed from `clients` after it started can no longer be looked up or approved (`unknown_client`), only denied; a login approved before the removal, or on an instance still on the old config, can still be paid out by an old instance until every instance runs the new config. A device session is a re-issue of the approving session, so it ends with that session's epoch and every `revokeAllSessions`, and it keeps the approving session's sign-in time, so it never counts as freshly authenticated beyond the approver; a device key follows `revokeWithSessions`. An API key grant is issued to the hash of a token derived from the device code, so no stored row can be redeemed without it (`OneTimeTokens.issueLinkToHash`), and an approval that loses the decision voids its grant (`voidLinkByHash`).

  State lives in the token store, which needs `incrementAttemptsByHash`. `@noctcore/auth/testing` adds `deviceCodeStoreConformance` for single use and the one decision; run it next to `tokenStoreConformance` (it runs on the memory, Prisma and Drizzle token stores). The audit log gains the `device_code.started`, `device_code.approved`, `device_code.denied`, `device_code.redeemed` and `device_code.refused` events. The basic example signs a scripted CLI in end to end.

  </details>

- `@noctcore/auth-drizzle`: `DrizzleProviderAccountStore` is the provider account store the OAuth plugin needs, on Drizzle ORM and PostgreSQL. ([#321](https://github.com/noctcore/auth/pull/321), [docs](https://noctcore.github.io/auth/build/drizzle/))

  <details><summary>Details</summary>

  It keeps the guarantees of the Prisma store: one user per provider subject and one account per provider per user (a primary key and a unique key, with `link` as one `INSERT ... ON CONFLICT DO NOTHING`), the issuer stored with the account, `unlink` with an optional subject, and unlinks of one user taken one at a time under the lock of the user's row in an owner table whose version an unlink bumps when it removed an account, so two unlinks of a user's last two accounts never both succeed. It runs READ COMMITTED whatever the database's default, and passes the store conformance suite on node-postgres and postgres.js. Its two tables, `auth_provider_account` and `auth_provider_account_owner`, come as Drizzle definitions (`authProviderAccounts`, `authProviderAccountOwners`) and as the additive migration `0001_provider_accounts.sql` with a rollback in `migrations/down/`. The migration check protects both tables, and a foreign key to `auth_provider_account` must let its rows go.

  </details>

- `@noctcore/auth-drizzle`: The new `@noctcore/auth-drizzle` package brings user and one-time token stores on Drizzle ORM, and PostgreSQL session and counter stores, to projects that use Drizzle instead of Prisma. ([#304](https://github.com/noctcore/auth/pull/304), [docs](https://noctcore.github.io/auth/build/drizzle/))

  <details><summary>Details</summary>

  The stores take a Drizzle PostgreSQL database on node-postgres or postgres.js (`drizzle-orm >=0.44.4 <1` as a peer) and pass the full store conformance suite on both drivers against a real PostgreSQL. Your user table stays yours: spread `authUserColumns()` into it, or map an existing table's columns, and the store refuses a map that would put the password hash among the columns it reads for a user. Every credential write is one guarded `UPDATE` checked by the rows it returned, a password rehash is a compare-and-set, sign-up is `INSERT ... ON CONFLICT DO NOTHING` so a taken address never fails a statement, and consuming a token is a `DELETE ... RETURNING`. A failed statement is rethrown with its SQLSTATE only, and an outage with a cause built from the driver error's system fields only: never Drizzle's or the driver's error, which carry the statement's parameters. The user table's email column needs a unique index on the email alone (not a per-tenant key, not a partial index), and the store checks its Drizzle definition for one when it is built. The session and counter stores follow the design of the Prisma adapter's Postgres stores: READ COMMITTED on the one transaction, the epoch fence and the per-user cap under the epoch row lock, the database clock, and a cleanup that never deletes a live row. The one transaction is bounded by a lock timeout and a statement timeout that apply to each wait and each statement, not by a cap on the whole transaction (5 and 10 seconds by default, a stricter limit already in force kept, and the statement limit must be above the lock limit). A create whose lock wait timed out wrote nothing and is tried once more, so a burst of logins for one user does not fail on the lock, and a create stuck behind the lock can hold a pooled connection for about two lock waits. The package ships its tables as Drizzle definitions and as an additive migration with a rollback, and an `auth-drizzle-check-migrations` command that catches a migration that would break or empty the library's tables by mistake. It is an allowlist: a statement that touches a library table (or, when you name it, your user table) is refused unless it is one of a few additive forms, such as a nullable column of a built-in type or a plain index, and a foreign key to a table the library deletes from must let its rows go. It is not a security boundary against someone who writes migrations on purpose to do harm: review migrations as code. In a drizzle-kit folder it checks exactly the files the journal lists, and a file left out by hand is pinned by its SHA-256. A string with a backslash before its closing quote is refused with a hint to write it as an `E'...'` string with each backslash doubled.

  </details>

- `@noctcore/auth-nextjs`: New package `@noctcore/auth-nextjs`: the Next.js App Router adapter, with guarded Server Actions and Route Handlers, session helpers that return results, and a presence-only proxy. ([#299](https://github.com/noctcore/auth/pull/299), [docs](https://noctcore.github.io/auth/build/nextjs/))

  <details><summary>Details</summary>

  `createNextAuth({ auth, trustedHops, csrf, roles })` gives `getSession`, `requireSession` and `requireRole`, which validate the session through the core on every request (the epoch fence applies) and answer `{ ok: false, code }` instead of throwing. `action()` wraps a Server Action and `route()` a Route Handler so neither runs without the Origin allowlist, the `Sec-Fetch-Site` check and the signed double-submit token, then the session guard. `presenceProxy()` is the `proxy.ts` helper: a redirect for a missing session cookie and the CSRF cookie handout, never the security check. The user type and the session attributes are inferred from `auth`, so a session goes back into its flows without a cast. Needs Next.js 16.4.5 or later within 16, and React 19.

  The repo also gains `examples/nextjs`, an App Router app with register, sign in, the session list, sign out and a password reset, and a Playwright suite against its production build.

  </details>

- `@noctcore/auth`: New `csrfOriginAllowed` export: the Origin and `Sec-Fetch-Site` part of the CSRF verdict, now the one check both `csrfRequestAllowed` and the tRPC WebSocket upgrade run. ([#295](https://github.com/noctcore/auth/pull/295), [docs](https://noctcore.github.io/auth/reference/configuration/#for-adapter-authors-the-csrf-layer))

  <details><summary>Details</summary>

  No answer changes: every request the HTTP verdict and the upgrade check refused before is refused now, and every one they let through still passes. Before, the WebSocket upgrade combined the core's Origin and `Sec-Fetch-Site` checks in its own copy of the HTTP rule, so a later change to that rule would not have reached the socket. The function takes a `policy` for a request with no `Origin` header (refused by default; `allowMissingOrigin` for a socket opened by a native client), and `Origin: null` is refused under either policy.

  </details>

### Fixes

- `@noctcore/auth-nestjs`: `SessionCookies.csrfToken` answers 403, not 500, for a request that passed the unsafe check and that a method override rewrote to GET. ([#268](https://github.com/noctcore/auth/pull/268))

  <details><summary>Details</summary>

  The request passed the unsafe check as the original method, so it still gets no token and no cookie, and it is refused like the gate refuses a forgery, with `Cache-Control: no-store`. A request that never passed the check is still refused by the gate. An exempt path runs no check, so a rewritten request there keeps the setup error.

  </details>

- `@noctcore/auth`: An email revert that failed in a `secureAccount` step can now be retried with the same unspent link, which runs every securing step again. ([#298](https://github.com/noctcore/auth/pull/298), [docs](https://noctcore.github.io/auth/learn/email-change/))

  <details><summary>Details</summary>

  Before, the first run had already moved the address back, so the retry was refused with `email_revert_address_moved` and whatever the failed step should have removed (a provider link, an API key) stayed. Now a run that fails after moving the address back leaves a marker under its link, and the retry removes the password again, revokes every session, runs the `secureAccount` hooks before and after, voids the pending tokens, and is spent only once all of that passes. A retried revert removes any password set since the failed run, the owner's included, and the owner resets it again from the restored address: a reset link the intruder asked for may have outlived the failed run, and nothing tells their password from the owner's. The marker expires with the link, a run whose address write committed and then threw leaves one too, and a retry that fails again keeps the marker it found. A link without the marker, on an account moved back by hand, is still refused.

  </details>

### Docs

- Release notes now come as one GitHub release per version, tagged `v<version>`, for all packages. ([#260](https://github.com/noctcore/auth/pull/260))

  <details><summary>Details</summary>

  The notes are grouped into behaviour changes and actions needed, new, fixes and docs, with the PR and docs links of each entry. The whole history from 0.5.0 on is in `CHANGELOG.md` at the repository root and on the docs site's changelog page. Each package's own `CHANGELOG.md` keeps its history.

  </details>

- Add a changelog page to the docs site, generated at build time from the release data, with the behaviour changes and the actions an upgrade needs called out. ([#259](https://github.com/noctcore/auth/pull/259), [docs](https://noctcore.github.io/auth/changelog/))

## 0.12.0 (2026-12-02)

### Behaviour changes and actions needed

- `@noctcore/auth`: `auth.reauthenticate` now reports the session it ends to the `onSessionsRevoked` hooks, with the new reason `reauthenticate` (added to `RevocationReason`), and writes a `session.revoked` audit event with the same reason. ([#247](https://github.com/noctcore/auth/pull/247))

  **Behaviour change:** the `onSessionsRevoked` hooks now run on every reauthentication, with the old session's id and handle. The built-in plugins treat a step-up as one session replaced by a fresh one, so the invitations plugin keeps pending invitations and the two-factor plugin keeps trusted devices, as they do for `revoke-one`. Check your own hooks, and any third-party plugin's: a hook that deletes data for every reason it does not list (a keep-list of reasons, say) will now run on every reauthentication, so add `reauthenticate` to that list. Apps that closed sockets by hand after `reauthenticate` can drop that code. A hook that throws is logged and still cannot fail the step-up.

  <details><summary>Details</summary>

  `auth.reauthenticate` now reports the session it ends to the `onSessionsRevoked` hooks, with the new reason `reauthenticate` (added to `RevocationReason`), and writes a `session.revoked` audit event with the same reason. Both happen right after the revoke, whether or not the reissue then succeeds.

  </details>

- `@noctcore/auth`: The `sessionAttributes` and `beforeSessionCreate` hook contexts carry a new `issue`: an empty object made for one issue and handed to both of its hooks, so a hook can key what it computed in `sessionAttributes` on it (a `WeakMap`) and find exactly that in `beforeSessionCreate`, even with other issues of the same user in flight. ([#249](https://github.com/noctcore/auth/pull/249))

  **Behaviour change:** the stamp is now stricter. Its issue time must be spelled without leading zeros, and its keyed hash covers the user id and the `version` with their lengths, so no field boundary can shift. A user id or `version` that is not well-formed text (a lone surrogate, which UTF-8 turns into U+FFFD, so two such ids could share one hash) gets no stamp, and its sessions are always read live. Stamps minted by 0.11.0 no longer verify after upgrading: those sessions read the standing live (a factor read, and for a user without a factor a user read and a policy call, on each request) until their next issue stamps them again. Nobody is signed out and no session gains access: an unverified stamp is only ever read live.

  <details><summary>Details</summary>

  The `sessionAttributes` and `beforeSessionCreate` hook contexts carry a new `issue`: an empty object made for one issue and handed to both of its hooks, so a hook can key what it computed in `sessionAttributes` on it (a `WeakMap`) and find exactly that in `beforeSessionCreate`, even with other issues of the same user in flight. Each run of the hooks gets a new one (the run before a second-factor challenge and the session after it are two). Hooks you write need no change; code that calls a hook function itself with a context object has to pass an `issue`.

  Under `enforcementStanding: 'at-issue'`, the two-factor plugin now ties each `twoFactorStanding` stamp to its issue by that object instead of to the user object. Two sign-ins in flight that pass one cached user object to `issueSession` no longer refuse each other with `two_factor_standing_replaced`. A stamp the plugin did not compute for this issue is refused when it arrives through `sessionAttributes`: one of an earlier issue, one of an issue another hook refused (even one minted in the same millisecond), and one copied from another issue still in flight. The `beforeSessionCreate` context is shared by every hook, so a hook that replaces `issue`, or writes the attributes after the plugin's check, can still get a stamp through; that gap is tracked in [#253](https://github.com/noctcore/auth/issues/253).

  The `enforcementStanding` JSDoc now says `createAuth` can check only a session attribute schema that accepts `{}`; one that requires keys of its own has to let `twoFactorStanding` through by your own check.

  </details>

### New

- `@noctcore/auth-nestjs`: Add `csrfGate(app)`, the module's CSRF check as plain Express middleware for `main.ts`. ([#248](https://github.com/noctcore/auth/pull/248))

  <details><summary>Details</summary>

  Add `csrfGate(app)`, the module's CSRF check as plain Express middleware for `main.ts`. Nest runs middleware after Express's body parsers, so `CsrfMiddleware` refused a forged unsafe request only after its body was read (up to the parser cap), and one over the cap was answered 413 by the parser. Mounted with `app.use(csrfGate(app))` after `NestFactory.create` and before `app.listen`, the gate runs the same checks with the module's resolved options ahead of the parsers, and answers a refusal with the same 403 before anything reads the body. A request it lets through is marked on the request object, so `CsrfMiddleware` hands it on without a second check or a second CSRF token. The mark records the method it was judged under: a safe request that a middleware after the gate rewrites to an unsafe method (a method override) is judged again in full by `CsrfMiddleware`, and refused by the guard if nothing judged it. The middleware stays on every route, so an app without the gate is checked as before. On an app without `AuthModule`, `csrfGate` throws an `AuthConfigError` where it is mounted.

  </details>

- `@noctcore/auth-trpc`: New `createAuthContext(...).ws(opts)` for tRPC's WebSocket adapter (`applyWSSHandler`, `getWSConnectionHandler`). ([#251](https://github.com/noctcore/auth/pull/251))

  <details><summary>Details</summary>

  New `createAuthContext(...).ws(opts)` for tRPC's WebSocket adapter (`applyWSSHandler`, `getWSConnectionHandler`). The upgrade must pass the same `Origin` allowlist and `Sec-Fetch-Site` checks as an HTTP mutation (`csrf.allowedOrigins`, `csrf.crossSiteOrigins`, `csrf.allowSameSite`), or the whole connection is refused with `forbidden` before anything reads the session: a WebSocket has no CORS, so a page on another origin could otherwise read every answer (cross-site WebSocket hijacking). A missing `Origin` is refused unless the new `webSocket: { allowMissingOrigin: true }` option is set, and `Origin: null` is always refused. A request that is not a WebSocket upgrade is refused with an `AuthConfigError`. No cookie is handed out on a socket: `ctx.auth.csrfToken()` and `writesCookies` procedures refuse with an `AuthConfigError` saying why. Every adapter middleware that reads the session validates the upgrade's session token again on each call, touching by the `touch` rule, and hands the procedure the session and user as they are now, so a sign-out, a password change or a revocation refuses the next call on an open socket with `session_expired` while the socket stays open; a running subscription ends at its next event check. `node(opts)` still refuses the socket, now pointing at `ws`. New exported types: `WebSocketOptions`, `WsContextInput`.

  </details>

## 0.11.0 (2026-11-27)

### New

- `@noctcore/auth`: New `auth.revokePasswordResets({ userId, meta? })`: voids the account's live reset links, and in code mode its codes and tickets, for a change your own code makes that must end a pending reset (an email change you run yourself, an admin moving the account to a new address, a support action). ([#238](https://github.com/noctcore/auth/pull/238))

  <details><summary>Details</summary>

  New `auth.revokePasswordResets({ userId, meta? })`: voids the account's live reset links, and in code mode its codes and tickets, for a change your own code makes that must end a pending reset (an email change you run yourself, an admin moving the account to a new address, a support action). It touches no other token (a pending email change, a revert link and a verification link stay live), never mails, is safe to repeat, answers `{ revoked }` and writes the new `password.reset_revoked` audit event (`{ userId }`) only when it removed a live one.

  </details>

## 0.10.0 (2026-11-24)

### Behaviour changes and actions needed

- `@noctcore/auth`, `@noctcore/auth-trpc`: Four changes to password reset, for apps that run the whole reset flow on the package. ([#211](https://github.com/noctcore/auth/pull/211))

  **Behaviour change:** Once the hash is written, a failure to lift the lockout or to mark the address verified no longer throws: it is logged as `Step after a password write failed` (with the step and the user id) and `resetPassword` answers ok. The lock stays until it ends or an admin clears it, and the address stays unverified. `changePassword` now voids a pending email change (and every reset token) before it writes, so a change whose write then fails or is refused has still cancelled the pending email change.

  <details><summary>Details</summary>

  **Fix: no reset link outlives a failed password write.** `resetPassword` and `changePassword` used to write the new hash first and void the reset links, codes and tickets after it, so a crash, a store error or a refused write left a code-mode ticket, or a link requested meanwhile, that could still set the password. They now void every reset token (and an email change started under the old password) before the write, and once more right after it, before the sessions end, so a link minted while the write ran dies even when ending the sessions throws. A failed or refused write leaves the old password and no link: the user asks again. The sweep after the write is tried twice. Whatever it does, every session is then ended, since the revocation is what signs an intruder out. If the sweep failed twice or the sessions could not be ended, the flow still writes `password.reset` (or `password.changed`) and sends the "password changed" mail for the write that happened, then throws the first failure; after a sweep that failed twice, a link minted during the write may stay live until it expires.

  **New: `auth.inspectPasswordReset({ token, meta })`** checks a reset link (the ticket in code mode) without spending it and without mailing anything, for a reset page on load. A live link answers `ok({ userId, email, expiresAt, secondFactorRequired })`: only the account's id and address, since anyone holding the link sees the answer. An unknown, expired or spent one answers `invalid_token`, whichever it is. It counts on the `password-reset` door with `resetPassword`, so a page that checks its link and then resets spends two hits of that door (10 a minute per IP by default); raise `throttle.doors['password-reset']` if your page does both. It writes `password.reset_inspected` or `password.reset_inspect_failed` (no user id for an unknown token). `secondFactorRequired` comes from the new `passwordResetRequirements` hook (`({ user }) => ({ secondFactor?: boolean })`, any `true` wins), which the two-factor plugin answers for a confirmed factor; an app that demands its own factor in `beforePasswordReset` answers it there. The hook may also return a `refuse(...)`, which the check answers, so an account your app always refuses at reset looks the same on the page; an account in an email revert lockout answers `invalid_token`, as its reset does. `@noctcore/auth-trpc` adds `inspectPasswordResetInput` and `resetInspectionOutput`.

  **Type change in `@noctcore/auth/testing`:** the valid branch of `TokenRedemption` (from `OneTimeTokens.redeemLink`, `redeemCode` and `peekLink`) now has a required `expiresAt`. Code that builds a valid `TokenRedemption` by hand, a fake token service in your tests say, must add it.

  **New audit event `password.reset_issued`** (`userId`, `data.kind` `link` or `code`, the request's IP and user agent) when a reset job stores a link or code, before its mail is handed over, also when the job runs on your queue. Nothing is written for a request that sends nothing; those keep writing `password.reset_request_ignored`.

  **New: account mails say where the request came from.** Mail events sent to the address an account already holds carry an optional `meta: { ip, userAgent? }` (type `MailRequestMeta`): `password-reset`, `password-reset-code`, `password-changed`, `lockout`, `account-exists` (where it is the sign-up attempt's IP, so the holder sees where it came from), `email-changed`, `email-change-reverted` and the two-factor plugin's mails. `PasswordResetJob` gains an optional `userAgent`, captured at the request, so the reset mail and the job's audit rows carry the request's IP and user agent when the job runs on a queue worker. Mails to an address the request names itself (`verify-email` after a sign-up, `email-change-confirm` to the new address) and mails to someone other than the account (`email-change-in-use`, `invitation`) never carry it, since nobody has proven that address belongs to the account. A mailer that ignores `meta` keeps working; if your queue stores the whole event, it now stores the IP and user agent too. Jobs queued before this release have no `userAgent` and run as before.

  </details>

### New

- `@noctcore/auth`, `@noctcore/auth-prisma`: New `PrismaUserStoreOptions.writeWhere` (also on `prismaStores`): a Prisma `where`, such as `{ closedAt: null }`, that a row must also match to take a new password hash (`setPasswordHash`), a verified mark (`markEmailVerified`) or an email change (`changeEmail`). ([#213](https://github.com/noctcore/auth/pull/213))

  <details><summary>Details</summary>

  New `PrismaUserStoreOptions.writeWhere` (also on `prismaStores`): a Prisma `where`, such as `{ closedAt: null }`, that a row must also match to take a new password hash (`setPasswordHash`), a verified mark (`markEmailVerified`) or an email change (`changeEmail`). It is combined with the store's own conditions through `AND`, in the same UPDATE, so an account your app closed on a column of its own refuses the write even when it was closed after your `beforePasswordReset` hook ran; the flows answer that as a refused write (`invalid_token` from a reset). Reads are unchanged, so login and lookups still find the row. An email revert (the `changeEmail` that also clears the password) is not guarded, since it only takes access away. Left out by default, so nothing changes unless you set it. The store checks the value when it is built and refuses with `AuthConfigError` anything but a plain object, and any guard that would match every row: an empty object anywhere in it (`{}`, `{ closedAt: {} }`), an `undefined` anywhere in it (Prisma reads it as no filter, so `{ orgId: process.env.ORG_ID }` with the variable unset would guard nothing), and an empty `AND` or `NOT` list (Prisma reads those as true). An empty `OR` matches no row, so it is allowed. A guard that matches every row in some other way (a condition every row meets) is not detected. The guard is copied and frozen, and each write gets a fresh copy, so neither the object you passed nor a Prisma extension that changes one call's `where` can change later writes. A column name Prisma does not know only shows at the first guarded write, which throws.

  The Prisma user store now rethrows a Prisma client error from `setPasswordHash`, `markEmailVerified`, `changeEmail` or the sign-up insert (`create`) as a `PrismaUserStoreError` without Prisma's message (keeping its `code`), since that message prints the whole call, the new password hash included, and a failed rehash is logged with it. This applies with or without `writeWhere`.

  In `@noctcore/auth`, an invitation sign-up (the invitations plugin's `register`) whose verified mark the store refuses now goes on with the account unverified: `afterRegister`, `onAccept` and the session see `emailVerified: false`, as the store holds it. It used to hand them `emailVerified: true` whatever the store answered. A mark that throws (a misspelled `writeWhere` column, an outage) is logged as `Marking an invited address verified failed` and treated the same way, so the membership and the session still follow; it used to fail the request with the invitation already spent.

  </details>

- `@noctcore/auth`: New session option `session.requireFreshAuth: { revokeSession?: boolean; revokeOtherSessions?: boolean }`, both `true` by default, so nothing changes unless an app sets it. ([#227](https://github.com/noctcore/auth/pull/227))

  <details><summary>Details</summary>

  New session option `session.requireFreshAuth: { revokeSession?: boolean; revokeOtherSessions?: boolean }`, both `true` by default, so nothing changes unless an app sets it. With `revokeSession: false`, `sessions.revoke` ends another device's session without a credential proof inside `freshAuthAge`; with `revokeOtherSessions: false`, `sessions.revokeOthers` signs out every other device without one. The door still needs a live session of the same user (`session_expired` otherwise), and `freshAuthAge` and every other door (the email change, two-factor enrollment and management, step-up) keep their check. Startup refuses a `requireFreshAuth` that is not an object, and a value under it that is not `true` or `false`.

  `sessions.revoke` now answers `{ revoked: true, sessionId }` for a session it ended, where `sessionId` is the session's store key, the same id `onSessionsRevoked` reports, so an app can close that session's live connections right after the call. A handle that names no session of the caller still answers `{ revoked: false }`, with no id. The store key is for the server only: if your route sends `result.value` to the client as it is, send `{ revoked: result.value.revoked }` instead, as the examples now do. The tRPC adapter's `revokedOutput` already strips the id. The new type `RevokeSessionOutcome` names the answer.

  </details>

- `@noctcore/auth`: New lockout option `throttle.lockout.sessionProofs: 'lockout' | 'door'`, default `'lockout'`, so nothing changes unless an app sets it. ([#212](https://github.com/noctcore/auth/pull/212))

  <details><summary>Details</summary>

  By default `reauthenticate` and `changePassword` prove the current password through login's lockout: a wrong one spends the account's sign-in budget, can lock the account, sends the lock mail and counts toward the permanent tier, and a correct one under a lock needs a free device slot. So whoever holds a session, a stolen one included, can lock the owner out of sign-in by guessing wrong current passwords.

  With `'door'`, each door's own per-user limit (`throttle.doors`, `password-change` and `reauthenticate`, 5 per 5 minutes by default) is the only budget. A wrong password writes `password.change_failed` and touches no lockout counter (no lock, no lock mail, nothing toward the permanent tier), and a temporary lock does not refuse a correct password from a live session. The permanent tier refuses these doors as before, which is only with `permanent.trustedDevices: false`. The trade-off: guesses from a stolen session then run at the doors' rate (each door has its own key: 1440 a day per door, 2880 across both, with the defaults) and never lock anything, so keep the door limits tight. `'door'` covers password guesses only: wrong second-factor codes at a step-up still count in the factor's budget, so a stolen session can still lock the factor, and each factor lock counts toward the permanent tier. `Throttle` gains a `sessionProofs` field, and startup refuses any other value.

  </details>

### Fixes

- `@noctcore/auth`, `@noctcore/auth-prisma`: A metrics port that throws no longer throws out of a flow. ([#228](https://github.com/noctcore/auth/pull/228))

  <details><summary>Details</summary>

  A metrics port that throws no longer throws out of a flow. Every count now goes through a guard that logs `Metrics port failed` with the counter's name, so a password change or reset still sends its "password changed" mail and answers its real outcome, and a background timeout no longer turns into an uncaught exception.

  A password reset whose sweep before the write, or whose write itself, throws now writes `password.reset_failed` (reason `write_failed`) before it throws, so the spent link is on the audit trail.

  If `changePassword` throws after the write (ending the sessions failed, or the sweep after the write failed twice), the password has changed and the caller's session may already be revoked, with no new session issued. Treat that throw as signed out and send the user to sign in with the new password.

  `PrismaUserStore` `writeWhere` now accepts `some: {}` and `none: {}` under a to-many relation (`{ memberships: { some: {} } }`), which narrow the write. It now also refuses `OR: []` inside a `NOT` (`{ NOT: { OR: [] } }` matches every row, also through an `AND` inside the `NOT`) and a list with an empty slot. `every: {}` and `is: {}` stay refused: ask for a related row with `isNot: null`.

  </details>

- `@noctcore/auth`: The two-factor plugin has three new flows for apps that run part of a sign-in themselves. ([#233](https://github.com/noctcore/auth/pull/233))

  <details><summary>Details</summary>

  - `auth.twoFactor.challenge({ userId, rememberMe?, epoch?, meta })` starts the second-factor challenge for a sign-in your app authenticated itself (an identity provider, a magic link of its own). It answers `null` when no factor is due (issue your own session then), or the same `{ challenge, methods }` a password login gives, finished with `verifyChallenge`. Each call counts on the plugin's `perIp` limit.
  - `auth.twoFactor.verifyProof({ userId, proof?, action, meta })` checks a second factor for a user your flow identified without a session (an app-owned reset, an invitation that overwrites an account). It uses the challenge's attempt budget, lockout, per-IP limit, replay guard and recovery-code spend, so it is never a faster way to guess codes. With a proof, a user with no confirmed factor, or no such user, answers `invalid_second_factor` like a wrong code. A code for a user without a confirmed factor never locks the account or climbs the permanent lockout tier. Without a proof it answers `{ proved: false }` when nothing is needed and `second_factor_required` when the user has a factor, which reveals whether the account has one, so call it (with or without a code) only for someone who already proved control of the account. Every call counts on the plugin's `perIp` limit. It never issues or touches a session.
  - `auth.twoFactor.reset({ userId, actor?, meta })` is an admin's reset of another user's factor: it deletes the factor, the recovery codes and the trusted devices, writes the new `two_factor.reset` audit event (with `data.actor`), and mails the owner the existing `two-factor-disabled` mail, now with `reset: true`. It trusts its caller: call it only after your own checks. Your existing `two-factor-disabled` template will tell the user they turned the factor off themselves until it reads `reset`. A step-up proof a session already holds survives the reset; revoke the user's sessions after a takeover.

  A login whose `sessionAttributes` fail your session attribute schema after a correct password now answers `invalid_credentials` (reason `invalid_session_attributes`) with a `login.failure` row, like a wrong password, instead of `forbidden`, so the answer no longer tells a caller the password was right. The schema error is still logged for you. Other ways of issuing a session still answer `forbidden`.

  </details>

- `@noctcore/auth`: With a second-factor plugin, the `beforeSessionCreate` hooks (and the `sessionAttributes` hooks that feed them) now also run after a correct password, before any challenge is made (`via: 'password'`, `beforeChallenge: true`). ([#231](https://github.com/noctcore/auth/pull/231))

  <details><summary>Details</summary>

  With a second-factor plugin, the `beforeSessionCreate` hooks (and the `sessionAttributes` hooks that feed them) now also run after a correct password, before any challenge is made (`via: 'password'`, `beforeChallenge: true`). An account a hook refuses gets the refusal's code (`invalid_credentials` by default) and a `login.failure` row with the hook's reason, and no challenge, so it never learns its password was right. The hooks run again for the session (`via: 'second-factor'`, or `'password'` when no challenge is due), so with the plugin every password login runs them twice.

  A correct password that a `beforeSessionCreate` hook refuses at login now counts as a wrong password in the lockout, with or without a plugin: it no longer clears the per-address counter or rehashes the password, so the lockout's next answer (with `revealLocked`, `account_locked` against `invalid_credentials`) cannot tell the two apart.

  An app's own re-issue of a session can now pass the two-factor plugin. Issue it with your own `via` and the caller's session as `inherit` (and its `authenticatedAt`, unless your flow just proved the password). The core checks that the session is live and the same user's (or takes the object the new `PluginContext.confirmLiveSession` returned before your flow ended sessions) and refuses it as `session_expired` otherwise; that check is new for every `via` of your own that passes an `inherit`. The new session's attributes, remember-me and cookie shape come from the stored copy, and a session the core read itself is fenced at its epoch, so a revoke-all that lands before the mint refuses it. The `beforeSessionCreate` hooks see it as `reissueOf`. For a user with a confirmed factor, the plugin lets it through only when that session was created after the factor's enrollment window closed, or holds an open step-up; without `inherit` it is refused as before. This is a best effort, not a proof that the session descends from a proof of the factor: a pre-enrollment session that one of the core's re-issues renewed after the window, or a login that raced the enrollment, passes it. Turn the factor on with `revokeOtherSessions: true` to end those. The core's own re-issues behave as before.

  </details>

- `@noctcore/auth`: The two-factor plugin has two new options. ([#235](https://github.com/noctcore/auth/pull/235))

  <details><summary>Details</summary>

  - `enrollmentWindow` (default `'10m'`, positive, at most `'24h'`) sets how long a pending secret from `enroll` accepts its confirmation code; `Enrollment.expiresAt` follows it. Confirming still needs a fresh password proof, and an enrollment challenge still ends with the challenge (5 minutes). The window also dates when a factor counts as set up for an app's own re-issue of a session, so shrinking it while enrollments are pending lets a session created between the new and the old end pass; turn factors on with `revokeOtherSessions: true` if you shrink it.
  - `enforcementStanding: 'at-issue'` or `{ mode: 'at-issue', version?, maxAge? }` (with `enforcement`; default `'live'`, unchanged) also decides the standing when a session is issued. A session issued unrestricted (a confirmed factor, or no factor required) is stamped in the `twoFactorStanding` session attribute and validates without reading the factor, the user or the policy until the stamp is `maxAge` old (default `'1d'`, at most `'30d'`); every other session is read live as before. The stamp is a keyed hash of the user, the version, the revocation epoch and the issue time, so a stamp copied from another session, user or store does not count, and a session whose stamp one of your own `sessionAttributes` hooks replaced is refused. After you require a factor of a user or change their policy, call the new `twoFactor.refreshStanding({ userId })`: it ends the user's sessions whenever `enforcement` is on, in either mode, so a stamp from an earlier spell under `'at-issue'` cannot come back after a rollback. A new `version` sends every older stamp back to live reads after a change to many users. A change you neither refresh nor version reaches a stamped session within `maxAge` (`sweepUnenrolled` still backs this up). With a session attribute schema, let `twoFactorStanding` through as an optional string: `createAuth` refuses a schema that refuses it.

  With `enforcement` on, `twoFactor.reset` of a confirmed factor now also ends the user's sessions, in either mode. The revocation reasons `TWO_FACTOR_STANDING_REVOCATION` (`two-factor-standing`) and `TWO_FACTOR_RESET_REVOCATION` (`two-factor-reset`) are exported from `@noctcore/auth/two-factor`. Plugins get `parseSessionAttributes(value)` on their context, to check at startup that the app's session attribute schema keeps what they add; a hand-written `PluginContext` stand-in has to add it.

  </details>

- `@noctcore/auth`, `@noctcore/auth-prisma`: A password write that throws may still have committed (the connection dropped after the commit). ([#230](https://github.com/noctcore/auth/pull/230))

  <details><summary>Details</summary>

  A password write that throws may still have committed (the connection dropped after the commit). `resetPassword` and `changePassword` now end every session in that case too, as after any write, before they write `password.reset_failed` or `password.change_failed` (reason `write_failed`) and rethrow. Ending the sessions when the write did not land costs a sign-in; keeping them when it did would keep an intruder in. After such a throw the account may have either password: tell the user to try the new one. If ending the sessions fails too, that failure is logged as `Closing after a password write that threw failed`, and the write's own error is the one thrown.

  An async metrics port (`count: async () => ...`, which TypeScript accepts as `Metrics`) that rejects is now caught and logged as `Metrics port failed`, in the flows and in the background timer, instead of becoming an unhandled rejection that ends a Node process by default. A logger that throws while that failure is reported is ignored.

  `PrismaUserStore` `writeWhere` now works out from the guard's shape which conditions match no row (`OR: []`, `in: []`) and carries that through `AND`, `OR`, `NOT`, `not`, `some`, `none`, `is` and `isNot`. A condition that then matches every row is refused at boot, such as `{ NOT: { OR: [{ OR: [] }] } }`, `{ NOT: { closedAt: { in: [] } } }`, `{ m: { none: { OR: [] } } }`, `{ p: { isNot: { OR: [] } } }` or `{ closedAt: { notIn: [] } }` (so a block list built from configuration fails boot while it is empty). So are `some` and `none` (or `is` and `isNot`) of one condition on one relation, on one key or split over the direct entries of one `OR`. This is a best-effort extra refusal, not a proof that a guard narrows: some match-all forms still pass, and the configuration reference lists examples. The store does not know the model: a misplaced relation filter or an unknown column still fails on the first guarded write, and a to-one relation filtered without `is` reads as a column, so write `is: { ... }`. Values JSON cannot write (a bigint, a Decimal, bytes, `Prisma.DbNull`) are read without throwing, and the check only ever adds a refusal: it never fails boot on a value it cannot read.

  </details>

## 0.9.0 (2026-11-24)

### Behaviour changes and actions needed

- `@noctcore/auth`: With `throttle.lockout.permanent` on, the count of locks in a row toward the permanent tier now starts over only when a sign-in completes: a session issued with `via: 'password'` or `via: 'second-factor'` and no `inherit`, so every factor is proved. ([#198](https://github.com/noctcore/auth/pull/198))

  **Behaviour change:** with the permanent tier on, accounts can reach it sooner than before. A correct password that opens a second-factor challenge, and a correct password at `reauthenticate` or `changePassword`, no longer start the count over; only a completed sign-in or a completed password reset does. Locks of the two-factor plugin's factor now count toward the tier, so a user with a second factor who keeps mistyping codes can be locked for good after `afterLocks` locks in a row, until an admin calls `auth.lockout.clear`. An app with its own second factor that finishes it through `issueSession` should issue with `via: 'second-factor'` so the sign-in counts as completed. Code that implements `PluginContext` itself (rather than taking it from `createAuth`) must add `recordFailedProof` and `escalateLock`. With the tier off, nothing changes.

  <details><summary>Details</summary>

  With `throttle.lockout.permanent` on, the count of locks in a row toward the permanent tier now starts over only when a sign-in completes: a session issued with `via: 'password'` or `via: 'second-factor'` and no `inherit`, so every factor is proved. Before, a correct password reset it before the `loginChallenge` hooks ran, so an attacker who held the password could reset the climb before every round of guessed codes and never reach the tier. The two-factor plugin's factor locks now count toward the tier too, in the same count as the password locks, and the permanent lock they bring about is carried out like a password one (the `lockout` mail, the `account.locked_permanently` audit row, the end of the sessions and `onPermanentLock`).

  New on the plugin context (`auth.context`): `recordFailedProof({ userId | email, meta })` counts a failed proof of the app's own (its own second factor, a PIN) in the account-wide budget and carries a lock it sets out like a password lock, where `throttle.recordFailure` only counted and its locks reached nobody. `escalateLock({ userId, meta })` counts a lock the app's own gate set toward the permanent tier. `Throttle` gains `signInCompleted` and `escalate`; `LockTarget` now lives with the throttle's types (still exported from the package root).

  </details>

### New

- `@noctcore/auth`: Two new lockout options, both off by default so nothing changes unless an app sets them. ([#200](https://github.com/noctcore/auth/pull/200))

  <details><summary>Details</summary>

  `throttle.lockout.countSuccesses` (default `true`): when `false`, a correct password's slot in the account-wide budget (`perAccount`) comes back, so only failures count and a user who signs in many times within the window is no longer locked. The slot comes back when the sign-in completes (a session issued with `via: 'password'` or `via: 'second-factor'` and no `inherit`), not when the password proves right, so a correct password that opens a second-factor challenge keeps spending until the factor is proved. At `reauthenticate` and `changePassword` it comes back right after the correct password, since the caller already holds a session. A completion hands back at most one slot, and never more slots than correct passwords reserved in the current account-wide window, however many sign-ins complete at once. Refunds are matched by count, not to the attempt that earned them: a completion that reserved nothing of its own (a challenge opened in an earlier window, a device sign-in) can take a slot another correct password in the window is owed. Slots owed in a window that ended, including one a lock ended, never come back in the next. Not atomic: a completion racing the first attempt of a new window, or racing a password reset, can hand back one slot of the new budget. `Throttle` gains `refundSuccess` and a `countSuccesses` field.

  `throttle.lockout.durations`: a list of lock durations used in place of `baseLock` and `maxLock`. Lock N in a row lasts entry N and the last entry repeats, so `['15m', '1h']` locks for 15 minutes, then an hour each time after. The two-factor plugin's factor locks climb the same ladder. Startup refuses an empty list, an entry that is not a duration or is zero, and `durations` together with `baseLock` or `maxLock`.

  With `revealLocked`, a lock that a racing request set and that can no longer be read is answered as one of the first lock's length: the first `durations` entry, or `baseLock` capped at `maxLock`. Before, it was `baseLock` uncapped, so the answer changes only for an app whose `baseLock` is longer than its `maxLock`, where it now matches the lock actually set. Such a configuration is still accepted (every lock is capped at `maxLock`), since refusing it at startup would stop apps that boot today.

  The docs now say that `context.recordFailedProof` must be given only an account the request is already acting on, and that wrong codes while enrolling a factor or at a step-up count toward the permanent tier like wrong codes at login.

  </details>

## 0.8.0 (2026-11-22)

### Behaviour changes and actions needed

- `@noctcore/auth`: `clientIp` now checks the `X-Forwarded-For` entry it picks, with a hop count or a proxy list: a port, brackets and an IPv6 zone id are stripped (`203.0.113.9:51234` reads as `203.0.113.9`, `[2001:db8::1]:443` as `2001:db8::1`, `fe80::1%eth0` as `fe80::1`), and what is left must be exactly one IPv4 or IPv6 address. ([#172](https://github.com/noctcore/auth/pull/172))

  **Behaviour change:** an entry that used to be returned as written can now give another answer. An entry with a port, brackets or a zone id gives the bare address, so per-IP counters and audit rows behind such a gateway move to the bare address (old per-port counters simply expire). An entry that is still not one IP (`not-an-ip`, port 0 or a port above 65535, a bracketed IPv4 address, an IPv4-mapped IPv6 address with a port and no brackets) is never returned: the socket address stands in for it, or `unknown` when there is none, so every such request from one proxy now shares that proxy's bucket. With a hop count and no socket address (the tRPC fetch adapter given no peer address), `clientIp` used to pick one entry too far left, an entry the client wrote; it now picks the same entry it picks with a socket address, so such deployments see a different client IP, and their per-IP counters move. A port must be 1 to 65535 with no leading zero. If you see your proxy's address as the client IP after upgrading, check what your proxy writes into `X-Forwarded-For`.

  <details><summary>Details</summary>

  `clientIp` now checks the `X-Forwarded-For` entry it picks, with a hop count or a proxy list: a port, brackets and an IPv6 zone id are stripped (`203.0.113.9:51234` reads as `203.0.113.9`, `[2001:db8::1]:443` as `2001:db8::1`, `fe80::1%eth0` as `fe80::1`), and what is left must be exactly one IPv4 or IPv6 address. Before, the entry was returned as written, so behind a gateway that writes the source port every connection got its own per-IP rate-limit bucket, and a proxy's junk reached audit events and session lists. With a proxy list, an entry that is not an address is never trusted, so the walk stops there. The NestJS and tRPC adapters read the IP through `clientIp` and get the same rule.

  </details>

- `@noctcore/auth`, `@noctcore/auth-nestjs`, `@noctcore/auth-trpc`: The CSRF options are now checked for their type at startup, in `resolveCsrfSettings` and so in both adapters (`AuthModule.forRoot` and `createAuthContext`), with an `AuthConfigError` naming the option. ([#190](https://github.com/noctcore/auth/pull/190))

  **Behaviour change:** a configuration that started before can now refuse to start. `allowSameSite` given as a string or a number (it ran in same-site mode for any truthy value, `"false"` included), `allowedOrigins` given as one string (it was read character by character, so every unsafe request was refused), and an `exempt` given as one string (read character by character, it exempted the path `/` from CSRF), or holding an entry that is neither a string nor a RegExp (the first unsafe request then threw), are refused at boot. Pass real booleans and lists, for example `allowSameSite: process.env.CSRF_ALLOW_SAME_SITE === 'true'`.

  <details><summary>Details</summary>

  The CSRF options are now checked for their type at startup, in `resolveCsrfSettings` and so in both adapters (`AuthModule.forRoot` and `createAuthContext`), with an `AuthConfigError` naming the option. `csrf.allowSameSite` must be `true` or `false` (or left out): it was read by truthiness, so the string `"false"` from the environment turned the weaker same-site mode on. `csrf.secrets` must be a list of strings or bytes, `csrf.allowedOrigins` and `csrf.crossSiteOrigins` lists of strings, and `csrf.headerName` a string. In the NestJS adapter, `csrf.exempt` must be a list of paths and RegExps.

  </details>

- `@noctcore/auth`, `@noctcore/auth-nestjs`, `@noctcore/auth-trpc`: During a CSRF secret rollover (`csrf.secrets: [NEW, OLD]`) a safe request now replaces a token signed by the previous secret with one under the current secret, in `handOutCsrfToken` and so in both adapters. ([#189](https://github.com/noctcore/auth/pull/189))

  **Behaviour change:** during a rotation, a page that kept the old token in memory (a single page app or desktop shell that read `csrfToken()` once, or a second tab) gets one 403 after another request reissued the cookie, because its header no longer equals the cookie. It should read the token again from the cookie or the token route, or retry once after a safe request. Before, such a page kept working until the old secret was removed, and then failed the same way.

  <details><summary>Details</summary>

  During a CSRF secret rollover (`csrf.secrets: [NEW, OLD]`) a safe request now replaces a token signed by the previous secret with one under the current secret, in `handOutCsrfToken` and so in both adapters. Before, any token that verified under any listed secret was kept, so no client moved to the new secret while the old one was listed: removing the old secret answered every client's next unsafe request with a 403, and a leaked old secret could not be retired early. The old secret can go once clients have made a safe request since the rollover; the NestJS guide and the CSRF learn page say so. The unsafe-request check is unchanged: the header must equal the cookie.

  </details>

- `@noctcore/auth-nestjs`: `describeRoutes` and the startup contradiction check now include the handlers a controller inherits from a base class or a mixin. ([#179](https://github.com/noctcore/auth/pull/179))

  **Behaviour change:** an app whose controller inherits a handler that is `@Public()` and also requires a role or fresh auth (on the handler, or through a `@Public()` on the subclass) no longer starts, and `AuthModule` throws `AuthConfigError` naming the route. So does an inherited `@RequireRole()` without the `roles` option. Remove one of the contradicting decorators.

  <details><summary>Details</summary>

  `describeRoutes` and the startup contradiction check now include the handlers a controller inherits from a base class or a mixin. They used to read only the controller's own prototype, so an inherited route (public ones included) was missing from the route list, and an inherited handler marked both `@Public()` and `@RequireRole()` (or `@RequireFreshAuth()`) was never checked. The chain is walked the way Nest's `MetadataScanner` finds routes: each method name is taken once at the nearest level, so an override in the subclass replaces the base handler, and an override without a route decorator is no route. The guard already failed closed at request time, so no route was open.

  </details>

- `@noctcore/auth`, `@noctcore/auth-redis`: `createAuth` refuses a device cookie or a trusted device that could outlive the session store's revocation epoch. ([#164](https://github.com/noctcore/auth/pull/164))

  **Behaviour change:** with the Redis store, an app whose `deviceMaxAge` or `trustedDevices.ttl` is not at least a minute shorter than `epochTtl` no longer starts. The defaults (30 days against 90) are unaffected, but an `epochTtl` below 30 days now needs a `deviceMaxAge` (and a `trustedDevices.ttl`) at least a minute shorter. Lower those, or raise `epochTtl`.

  <details><summary>Details</summary>

  `createAuth` refuses a device cookie or a trusted device that could outlive the session store's revocation epoch. The lockout device cookie is fenced by the user's epoch alone, and a store that forgets an epoch reads it as 0 again, so a cookie revoked by a sign-out everywhere used to verify once more after the epoch lapsed.

  - `SessionStore` has a new optional `epochTtlMs`: how long the store keeps a user's epoch after its last write. Leave it out when the epoch never lapses (nothing changes for such a store).
  - `RedisSessionStore` reports its `epochTtl` (90 days by default) as `epochTtlMs`.
  - `createAuth` throws `AuthConfigError` unless `throttle.lockout.deviceMaxAge` is at least a minute shorter than the store's `epochTtlMs`, and the two-factor plugin does the same for `trustedDevices.ttl`. The minute is the clock skew a device cookie is allowed (`DEVICE_CLOCK_SKEW_MS`): its issue time comes from the server that set it, so equal values are refused too.
  - `createAuth` refuses a session store whose declared `epochTtlMs` or `maxSessionTtlMs` is not a positive number (NaN, zero, negative or not a number), instead of skipping the check.
  - `adoptLegacySessions` carries the wrapped store's `epochTtlMs` over, the plugin context's `sessions` exposes it, and the session store conformance suite checks that a bump keeps the epoch for the declared time.

  </details>

- `@noctcore/auth`: An `idleTimeout` function's value is now checked against `session.touchInterval` at each sign-in, by the same rule that stops the boot for a fixed value. ([#180](https://github.com/noctcore/auth/pull/180))

  **Behaviour change:** a sign-in for which the `idleTimeout` function returns a value no longer than `touchInterval` now throws an `AuthConfigError` before any session is written, instead of issuing a session that expires while in use. Sessions whose value is longer still mint as before. To fix it, shorten `touchInterval` or raise the function's shortest value above it.

  <details><summary>Details</summary>

  An `idleTimeout` function's value is now checked against `session.touchInterval` at each sign-in, by the same rule that stops the boot for a fixed value. Before, the startup check skipped a function and the mint stored whatever it returned, so `idleTimeout: () => '10m'` with `touchInterval: '15m'` issued sessions that were never touched under steady use and were refused as `idle` ten minutes after sign-in while the user was active.

  </details>

- `@noctcore/auth`: `invitations.register` now refuses an address held for the owner of an email change away from it that can still be reverted, with the answer it gives a taken address (`email_in_use`, the same audit row) and without spending the invitation. ([#176](https://github.com/noctcore/auth/pull/176))

  **Behaviour change:** `invitations.register` now refuses a held address it used to accept, and `auth.isAddressHeld` now answers `false` (it answered `true`) when the account holding the address is gone or the user store has no `changeEmail`. Plugin authors gain `isAddressHeld(email)` on the plugin context.

  <details><summary>Details</summary>

  `invitations.register` now refuses an address held for the owner of an email change away from it that can still be reverted, with the answer it gives a taken address (`email_in_use`, the same audit row) and without spending the invitation. It used to create an account on the held address, so an intruder who changed an account's address could invite the old one and leave the owner's revert answering `email_revert_address_taken`. The account is read before the hold, so an email change confirmed between the two reads is still seen. New `isAddressHeld(email)` on the plugin context, so a plugin that creates users applies the same rule. Sign-up, invitation sign-up, `auth.isAddressHeld` and the plugin context now share one rule for a held address: a hold whose account is gone, or a store without `changeEmail`, holds nothing (as sign-up already treated it). The docs no longer list invitations among the paths an app must guard with `isAddressHeld` itself.

  </details>

- `@noctcore/auth`: `adoptLegacySessions` now drops a legacy session whose `idleTimeoutMs` is no longer than `session.touchInterval`, by the rule a sign-in applies to an `idleTimeout` function. ([#187](https://github.com/noctcore/auth/pull/187))

  **Behaviour change:** a legacy cookie whose record has such an idle timeout is now refused as `session_unknown` on its first request after the upgrade and its cookie is cleared, so that user signs in once more, instead of being signed out within the short idle timeout. The idle timeout is never raised to fit: that would let a legacy session outlive its own record. Records with a longer idle timeout are adopted as before.

  <details><summary>Details</summary>

  `adoptLegacySessions` now drops a legacy session whose `idleTimeoutMs` is no longer than `session.touchInterval`, by the rule a sign-in applies to an `idleTimeout` function. Before, it was adopted as written: under steady use it was never touched and was refused as idle while its user was active. The drop is reported to `logger` with the user id only, like a malformed record. The check runs on the session manager's lookups; a direct `get` on the wrapper has no touch interval to check against and adopts as before.

  </details>

- `@noctcore/auth`, `@noctcore/auth-prisma`: A one-time code check now counts its attempt on the code it read, and a link extend never revives a link that expired meanwhile. ([#188](https://github.com/noctcore/auth/pull/188))

  **Behaviour change:** a code check whose code was replaced by a resend, or spent by a concurrent winner, before its attempt was counted now answers `consumed` (a guess at a code that no longer exists is never compared), where it answered `mismatch`, `exhausted` or, through the old count, charged the new code. The flows report it with the `consumed` reason (`reset_code_consumed`, `verification_consumed`, `email_change_consumed`), all still `invalid_token`. For store authors: `tokenStoreConformance` now expects `incrementAttemptsByHash` and the `now` argument of `extendExpiry`, so a third-party `TokenStore` fails the new cases until it adds them. Implement both as updates guarded on `(purpose, hash)` (and on `expiresAt` after `now` for the extend) that never insert.

  <details><summary>Details</summary>

  - `TokenStore` has a new optional `incrementAttemptsByHash(purpose, hash, max)`: the capped attempt increment of `incrementAttempts`, on the token with that hash only, null when that token is gone or at the cap. `MemoryTokenStore` and `PrismaTokenStore` (a guarded `update`, no schema change) implement it. A code resent between a check's read and its count used to be charged for the guess at the old code, and the old code answered as if it had been compared; the resent code now keeps every attempt. A store without it still works and counts by user and purpose, as before.
  - `extendExpiry` now takes the time as a fourth argument and refuses a token whose expiry is not after it, in the same update. `MemoryTokenStore` and `PrismaTokenStore` implement it. The consume and put fallback of `extendLink` (for a store without `extendExpiry`) no longer puts back a link that expired between its check and the put.
  - The fallback's two remaining gaps are documented on `TokenStore` and in the store adapter guide: its put replaces a link of the same user and purpose issued in between, and a put that fails after the consume loses the link.
  - `tokenStoreConformance` has three new cases: `extendExpiry` never extends an expired token, and `incrementAttemptsByHash` counts only the token with that hash and never passes the cap under concurrent callers.

  </details>

- `@noctcore/auth-trpc`: `assertNoSecretQueries` catches more secret names in a query's input, and splits a key into words in linear time. ([#191](https://github.com/noctcore/auth/pull/191))

  **Behaviour change:** a router whose queries take one of these names in their input now fails `assertNoSecretQueries` where it used to pass. That includes a postal `pincode` field and an `accessKeyId`. Make the procedure a mutation, or list its path in `allow` once checked by hand.

  <details><summary>Details</summary>

  New names: run-together forms behind a lead the camelCase form already flagged (`pincode`, `newpin`, `oldpin`, `currentpin`, `twofactorcode`, `2facode`, `hotpcode`), `hotp` and `pwd` as words, `credential`, `jwt`, `bearer` and `authorization` as the last word of a key (`credentials`, `accessJwt`; `credentialId`, `jwtIssuer` and `authorizationUrl` still pass), and the key pairs `privateKey`, `accessKey`, `signingKey` and `encryptionKey` beside `apiKey`, written as two words or one (`apikeys` used to slip through). `publicKey`, `keyboard`, `sessionId`, `pass` and `signature` still pass: the first two are no secret, and the last three are as often a plain identifier, a flag or a value meant for a URL.

  The word split used a regular expression that backtracked over every run of capitals, about 5 s on a 100,000 character all-caps key. It is now one pass over the key and gives the same words on every input.

  </details>

- `@noctcore/auth-trpc`: `assertNoSecretQueries` now catches plural and run-together secret names in a query's input: `recoveryCodes`, `backupCodes`, `passwords`, `apiTokens`, `accessTokens`, `resettoken`, `otpcode`, `verificationcode` and `apiKey` (and its plural). ([#171](https://github.com/noctcore/auth/pull/171))

  **Behaviour change:** a router whose queries take one of these names in their input now fails `assertNoSecretQueries` where it used to pass. Make the procedure a mutation, or list its path in `allow` once checked by hand.

  <details><summary>Details</summary>

  `assertNoSecretQueries` now catches plural and run-together secret names in a query's input: `recoveryCodes`, `backupCodes`, `passwords`, `apiTokens`, `accessTokens`, `resettoken`, `otpcode`, `verificationcode` and `apiKey` (and its plural). It used to match whole words only, so a secret named that way travelled in the request URL without failing the check. A key is split into words (camelCase, snake_case, kebab-case), and a word matches when it is a secret word, its plural, or ends in a long secret word (`token`, `password`, `secret`); `code`, `pin` and `otp` match alone or behind a known lead such as `otp`, `verification` or `reset`. Names such as `postcode`, `barcode`, `pinned` and `spinner` still pass.

  </details>

- `@noctcore/auth`, `@noctcore/auth-nestjs`, `@noctcore/auth-trpc`: The startup option checks are finished: the value options listed below, which were read without a type check, now refuse a value of the wrong type when `createAuth`, a plugin, a factory (`argon2id`, `turnstile`, `pwnedPasswords`) or an adapter starts, with an `AuthConfigError` that names the option, instead of a raw `TypeError` at startup or a crash on the first request that reads it. ([#193](https://github.com/noctcore/auth/pull/193))

  **Behaviour change:** a configuration that started before can now refuse to start. Each value refused was already broken (it crashed on first use, turned a check off, or quietly meant something else), but a deployment that passes one stops booting until it is fixed. Now refused:

  <details><summary>Details</summary>

  The ports (`logger`, `clock`, `metrics`, and the `logger` of `turnstile` and `pwnedPasswords`) are not checked.

  - `throttle: { lockout: null }` boots with the defaults, like a missing `lockout` (it threw a `TypeError`).
  - A duration that does not parse (`'15 min'`, `NaN`, a negative number) throws an `AuthConfigError` naming the key instead of a `TypeError` from the parser: the flow `ttl`s, `passwordReset.ticketTtl`, `emailChange.revertTtl` and `blockAfterRevert`, the `session` durations, the `throttle.lockout` durations and rule windows, `background.timeout`, and the plugins' durations and rule windows.
  - A missing `csrf`, `csrf.secrets` or `csrf.allowedOrigins` in either adapter throws an `AuthConfigError` naming it instead of a `TypeError`.
  - A `session.idleTimeout: null` now gives the default on every sign-in; it passed the startup check and then threw on each sign-in.
  - A `null` `twoFactor` `required`, `enforcement` or `importedRecoveryCodes`, a `null` `previousSecret`, `background`, `background.maxPending`, `clientIpHeader` and `argon2id(null)` or `pwnedPasswords(null)` count as left out.

  - a list with an empty slot (`[, '/webhook']`, a hole in `csrf.secrets`, `csrf.allowedOrigins`, `csrf.crossSiteOrigins`, `csrf.exempt`, `previousSecret`, `plugins` or membership `adminRoles`): the checks walked the list with `.some` or `.every`, which skip a hole, and later code read it as `undefined`;
  - an `emailVerification.kind`, `passwordReset.kind` or `emailChange.kind` other than `'code'` or `'link'` (a typo such as `'Link'` ran the other kind);
  - a `urls` entry, `passwordReset.enqueue`, `background.waitUntil`, a plugin's `flows`, membership `canManage`, twoFactor `required`, or an adapter's `roles` that is not a function (each threw on the first request that called it);
  - a `password.breachCheck` that is neither a function nor `false`, and a `captcha` without a `verify` function (the string `"false"` counted as configured, and the first sign-up or login threw);
  - a `secret` that is neither a string nor bytes, a `session.cookie.name` that is not a string, a `session.attributes` without `parse`, and a fixed `session.cookie.sameSite` other than `'lax'`, `'strict'` or `'none'` (`'None'` skipped the check that refuses `None` without Secure; a function's value is checked the same way when a cookie is built);
  - a `plugins` that is not a list of plugins with an `id`, or a plugin `requires` that is not a list;
  - a `throttle.lockout` rule that is not an object (it fell back to the default silently);
  - in `argon2id()`, an `unsafeAllowWeakParameters` that is not `true` or `false`, a cost parameter that is not a whole number of at least 1, and a `secret` that is not bytes;
  - in `turnstile()`, a missing or empty `secret`, a `checkAction` that is not `true` or `false` (read by truthiness), an `expectedHostnames` given as one string (matched as a substring, so any part of the host name passed), a `timeoutMs` that is not a number above zero, and a `fetch` or `onResult` that is not a function; in `pwnedPasswords()` the same for `timeoutMs`, `fetch` and `onResult`, and a `userAgent` or `baseUrl` that is not a string;
  - a `clientIpHeader` that is not a string (it was coerced with `String`);
  - in `createAuthMiddlewares(t, { rateLimits })` and `rateLimited(name, rule)`, a rule that is not an object, a `limit` that is not a whole number of at least 1 (a `NaN` or zero limit refused every call), and a `window` that is not a duration longer than zero.

  To fix a refused value, convert it first, for example `process.env.CHECK_ACTION === 'true'`, `Number(process.env.LIMIT ?? 10)`, or a list built with `.split(',')`.

  </details>

- `@noctcore/auth-trpc`: Every session check (`authed`, `freshAuth`, `role`, `protectedProcedure`, and the nestjs-trpc `AuthGuardMiddleware`, `AuthedMiddleware`, `FreshAuthMiddleware` and `RoleMiddleware`) now keeps a subscription's events behind it. tRPC builds the context once per HTTP request and an SSE subscription (`httpSubscriptionLink`) is one request that stays open, so a stream opened before a sign-out, a password change or a revocation kept sending events to that browser until the client left or `sse.maxDurationMs` ended it. ([#192](https://github.com/noctcore/auth/pull/192))

  **Behaviour change:** an open subscription behind a session check used to keep sending events after its session was revoked, expired or its user deleted; it now ends with `session_expired` at the first event after the bound. The check does not count as activity, on purpose: a page that only reads an SSE stream sends no activity, so the stream ends with `session_expired` once `idleTimeout` passes and the user is signed out. A bad `revalidateSubscriptions` value stops the boot with an `AuthConfigError`. Pass `revalidateSubscriptions: false` to keep the old behaviour.

  <details><summary>Details</summary>

  Every session check (`authed`, `freshAuth`, `role`, `protectedProcedure`, and the nestjs-trpc `AuthGuardMiddleware`, `AuthedMiddleware`, `FreshAuthMiddleware` and `RoleMiddleware`) now keeps a subscription's events behind it. tRPC builds the context once per HTTP request and an SSE subscription (`httpSubscriptionLink`) is one request that stays open, so a stream opened before a sign-out, a password change or a revocation kept sending events to that browser until the client left or `sse.maxDurationMs` ended it. Now, before an event leaves, when the last check that saw the session live started longer ago than the new `revalidateSubscriptions` option of `createAuthContext` (default `'30s'`, a number in seconds, `0` for every event, `false` to turn it off), the session is validated again without counting as activity and its user loaded, and a refusal ends the stream with `session_expired` (or `two_factor_enrollment_required`) in place of the event. A stream that sends nothing reads nothing. A store failure ends the stream with `internal`, which the client retries by reconnecting. The bound is read on the core's clock, which is not monotonic: a backwards step delays the next check. A procedure that returns an observable is read as an async iterable, as tRPC's SSE handler reads it.

  </details>

- `@noctcore/auth`: `createAuth` now refuses, with an `AuthConfigError` that names the key, option values that used to boot and then quietly turn a check off: a boolean option that is not a real boolean, an attempt count or rate limit that is not a whole number of at least 1, and a zero window or lock duration. ([#165](https://github.com/noctcore/auth/pull/165))

  **Behaviour change:** a configuration that booted before can now throw at startup. Each value refused was already broken, but a deployment that passes one stops booting until it is fixed. Now refused:

  <details><summary>Details</summary>

  `createAuth` now refuses, with an `AuthConfigError` that names the key, option values that used to boot and then quietly turn a check off: a boolean option that is not a real boolean, an attempt count or rate limit that is not a whole number of at least 1, and a zero window or lock duration. The plugins check their options the same way when they are created.

  A `NaN` lockout limit from `Number(undefined)` meant the account never locked; a `NaN` `maxAttempts` meant wrong guesses never spent a code (only the door rate limits still applied); the string `"false"` for `registration.revealExisting` read as on, so sign-up answered `email_in_use` for taken addresses; a `NaN` `password.policy.minLength` accepted an empty password.

  - a string, number or other non-boolean for `registration.revealExisting`, `registration.autoLogin`, `passwordReset.markEmailVerified`, `session.cookie.secure`, `throttle.lockout.revealLocked` and `throttle.lockout.permanent.trustedDevices`, and in the plugins for invitations `recheckInviter` and membership `revokeSessionsOnChange` (where `"true"` used to read as off);
  - a `NaN`, `Infinity`, fractional, zero, negative or non-number `emailVerification.maxAttempts`, `passwordReset.maxAttempts`, `emailChange.maxAttempts`, and `limit` under `throttle.lockout` (`perAccountIp`, `perAccount`, `perDevice`) or `throttle.doors`;
  - a zero `window` under `throttle.lockout` or `throttle.doors`, a `throttle.doors` rule with a missing limit or a missing or unparsable window, and a zero `throttle.lockout.baseLock` or `maxLock`;
  - a `password.policy.minLength` that is not a whole number (as well as below 8, as before), and a `password.policy.maxLength` that is not a whole number of at least `minLength`, `Infinity` included;
  - twoFactor `trustedDevices: true` (or any value that is neither `false` nor an object), which untyped callers could pass and which turned trusted devices on with the defaults.

  A key left out, `undefined` or `null` still gives its default, and a `null` door rule still falls back to the door's default. For `password.policy`, an `undefined` or `null` `minLength` or `maxLength` now keeps the default (12 and 256) instead of overwriting it; before, it disabled that bound. To fix a refused value, convert it first, for example `process.env.REVEAL_EXISTING === 'true'`, or a number with a fallback.

  </details>

- `@noctcore/auth-trpc`: `writesCookies`, and `WritesCookiesMiddleware` on nestjs-trpc, now refuse a query, as they already refused a subscription and a streamed batch. ([#170](https://github.com/noctcore/auth/pull/170))

  **Behaviour change:** a procedure that is not a mutation and carries `writesCookies` used to run; it is now refused on every call with an `AuthConfigError` before it runs (the client sees `internal`), and `assertProceduresGuarded` fails on it. Make it a mutation. A mutation marked `writesCookies` without any other CSRF check in its chain used to run on a forged request; it is now refused with `forbidden` (403). A request from your own page with the CSRF token passes as before.

  <details><summary>Details</summary>

  `writesCookies`, and `WritesCookiesMiddleware` on nestjs-trpc, now refuse a query, as they already refused a subscription and a streamed batch. A query skips the CSRF check and runs on a GET, which a link on another site can send with the `SameSite=Lax` session cookie, so a cookie-writing query let that site sign the user out or make any other session write the query did. They also run the CSRF check on the mutation themselves, so a cookie writer built on a bare `t.procedure` (no `publicProcedure` or session check in front) is refused when forged instead of running. `assertProceduresGuarded` now also names a query or subscription marked `writesCookies`.

  `ProcedureAccess`, the item type `describeProcedures` returns, gains a required `writesCookies: boolean` field. Code that builds `ProcedureAccess` literals, or deep-equals the output of `describeProcedures`, needs the new field.

  </details>

### New

- `@noctcore/auth`, `@noctcore/auth-nestjs`, `@noctcore/auth-trpc`: The NestJS and tRPC adapters now run one CSRF implementation, in the core, instead of a copy each: the option checks (`resolveCsrfSettings`), the cookie reading (`readCsrfCookies`), the verdict on an unsafe request (`csrfRequestAllowed`), the token a safe request hands out (`handOutCsrfToken`), the cookies written with a new or ended session (`bindCsrfToSession`, `startCsrfPreSession`) and the Node `Set-Cookie` appender (`appendSetCookie`). ([#183](https://github.com/noctcore/auth/pull/183))

  <details><summary>Details</summary>

  The NestJS and tRPC adapters now run one CSRF implementation, in the core, instead of a copy each: the option checks (`resolveCsrfSettings`), the cookie reading (`readCsrfCookies`), the verdict on an unsafe request (`csrfRequestAllowed`), the token a safe request hands out (`handOutCsrfToken`), the cookies written with a new or ended session (`bindCsrfToSession`, `startCsrfPreSession`) and the Node `Set-Cookie` appender (`appendSetCookie`). The core also exports the `isSafeMethod` its CSRF checks already used. An app that mounts both adapters gets the same answer from each for the same cookies, and a change to the rules lands once. The adapters answer every request exactly as before: same checks, same cookies and attributes, same error codes.

  New exports for adapter authors in `@noctcore/auth`: `resolveCsrfSettings`, `readCsrfCookies`, `csrfRequestAllowed`, `handOutCsrfToken`, `bindCsrfToSession`, `startCsrfPreSession`, `appendSetCookie` and `isSafeMethod`, with the types `CsrfSettings`, `CsrfSettingsInput`, `CsrfContext`, `CsrfCookies`, `CsrfSessionRef`, `CsrfHandout` and `SetCookieTarget`.

  </details>

- `@noctcore/auth`, `@noctcore/auth-prisma`: One-time codes and links no longer lose a race with a concurrent request. ([#174](https://github.com/noctcore/auth/pull/174))

  <details><summary>Details</summary>

  - A submitted code that is expired, exhausted or at its last wrong guess is now removed by the hash that was read (`consume`), not by user and purpose. A code resent between the submit's read and its delete used to be removed with it and then answered `unknown`; it now stays valid.
  - `OneTimeTokens.extendLink` no longer writes a link back with `put`. When the link was spent between the read and the write (two clicks on one revert link, one taking the lockout branch while the other spends it), the spent link used to be stored again with a far future expiry. It now stays spent.
  - `TokenStore` has a new optional `extendExpiry(purpose, hash, expiresAt, now)`: it moves the expiry of the token with that hash only while it still exists and has not expired, in one step, and returns whether it changed one. `MemoryTokenStore` and `PrismaTokenStore` (a guarded `update`, no schema change) implement it. A store without it still works: `extendLink` then consumes the link and puts it back, which never revives a spent link but hides the link for one round trip.
  - `tokenStoreConformance` has three new cases: a consume by the hash of a replaced token leaves the replacement, and `extendExpiry` extends a live token, creates nothing and never brings back a consumed one, also when racing the consume.

  Behaviour change for store authors: `tokenStoreConformance` now expects `extendExpiry`, so a third-party `TokenStore` without it fails the two `extendExpiry` cases until it adds one. Implement it as an update guarded on `(purpose, hash)` that never inserts (no upsert). Nothing changes at runtime for such a store beyond the fallback above.

  </details>

### Fixes

- `@noctcore/auth`: `clientIp` now treats an empty socket address (`remoteAddress: ''`) as missing in every branch: with 0 hops, with a hop count and no usable header entry, and with a proxy list. ([#184](https://github.com/noctcore/auth/pull/184))

  <details><summary>Details</summary>

  `clientIp` now treats an empty socket address (`remoteAddress: ''`) as missing in every branch: with 0 hops, with a hop count and no usable header entry, and with a proxy list. It used to return `''`, which reached rate-limit keys and audit rows as an empty IP; it now returns undefined, which the NestJS and tRPC adapters turn into `unknown`, as for a request with no socket address. Node and Bun do not report an empty peer in practice.

  </details>

- `@noctcore/auth`: A `secret`, `previousSecret` entry, argon2id pepper or csrf secret made as a `Uint8Array` in another realm (a `vm` context, some test environments) is accepted: the startup checks no longer use `instanceof Uint8Array`, which is false across realms. ([#195](https://github.com/noctcore/auth/pull/195))

  <details><summary>Details</summary>

  A `secret`, `previousSecret` entry, argon2id pepper or csrf secret made as a `Uint8Array` in another realm (a `vm` context, some test environments) is accepted: the startup checks no longer use `instanceof Uint8Array`, which is false across realms. A `DataView` and a wider typed array such as a `Uint16Array` are still refused.

  </details>

- `@noctcore/auth`: The per-user session cap never evicts the session the mint just wrote. ([#168](https://github.com/noctcore/auth/pull/168))

  <details><summary>Details</summary>

  The per-user session cap never evicts the session the mint just wrote. The eviction used to sort every live session by `createdAt` and cut from the old end, so a new session whose creation time tied an older one (same millisecond, with the store's listing order deciding the tie) or came before it (an instance whose clock is behind) could be deleted by its own mint: the sign-in succeeded with a dead token, listed its own id in `evicted` and fired `onSessionsRevoked('evicted')` for it.

  When a cap is set, a mint now reads the user's sessions once before it writes (one extra `listByUser` per mint). After the write it evicts, oldest first by `createdAt` and then by id, only sessions that were stored before it began or that sort before it, and never itself. A tie or a lagging clock still evicts the older session, and of two sign-ins racing at a cap of one exactly one is left. Two narrow cases remain: a sign-in that stalls before its write while a later one finishes can leave one session over the cap until the next sign-in, and sign-ins on instances whose clocks disagree can evict each other. The session store conformance suite gains two cases: a mint at a cap of one at the same instant keeps its own session, and two mints racing at a cap of one leave exactly one session and report each eviction once.

  </details>

- `@noctcore/auth`: `reauthenticate` and `changePassword` now spend login's lockout budgets before they check the current password, through the same gate and counters: the per (account, IP) and account-wide budgets while the account is unlocked, so guesses through login and both doors add up, and under a lock the trusted devices' shared budget, the live session counting as one more device. ([#162](https://github.com/noctcore/auth/pull/162))

  <details><summary>Details</summary>

  `reauthenticate` and `changePassword` now spend login's lockout budgets before they check the current password, through the same gate and counters: the per (account, IP) and account-wide budgets while the account is unlocked, so guesses through login and both doors add up, and under a lock the trusted devices' shared budget, the live session counting as one more device. A stolen session that is alive but not fresh no longer gets about 30 checked guesses per 15 minutes while login answers locked; it gets no more than a stolen device cookie would at login. The owner can still step up under a lock someone else set. A refused attempt answers `invalid_credentials` (or `account_locked` with `revealLocked`), like login, after the same password check. Callers that prove the right password within the budgets see no change.

  </details>

- `@noctcore/auth-trpc`: The nestjs-trpc middleware classes (`AuthGuardMiddleware`, `CsrfMiddleware`, `AuthedMiddleware`, `WritesCookiesMiddleware`, and the classes `RoleMiddleware`, `FreshAuthMiddleware` and `RateLimitMiddleware` make) now fit nestjs-trpc's `TRPCMiddleware` type under `strict`, so they go in `globalMiddlewares` and `@UseMiddlewares` without a cast. ([#141](https://github.com/noctcore/auth/pull/141))

  <details><summary>Details</summary>

  The nestjs-trpc middleware classes (`AuthGuardMiddleware`, `CsrfMiddleware`, `AuthedMiddleware`, `WritesCookiesMiddleware`, and the classes `RoleMiddleware`, `FreshAuthMiddleware` and `RateLimitMiddleware` make) now fit nestjs-trpc's `TRPCMiddleware` type under `strict`, so they go in `globalMiddlewares` and `@UseMiddlewares` without a cast. Their `use` now takes `NestTrpcMiddlewareOptions`, exported by name, whose `next` takes an optional `ctx` typed as nestjs-trpc types it. Runtime behaviour is unchanged, and the package still needs no nestjs-trpc types.

  </details>

- `@noctcore/auth-trpc`: `createAuthContext(...).node` now refuses tRPC's WebSocket adapter (`applyWSSHandler`) with an `AuthConfigError` naming the reason, before it reads a cookie or validates a session. ([#161](https://github.com/noctcore/auth/pull/161))

  <details><summary>Details</summary>

  `createAuthContext(...).node` now refuses tRPC's WebSocket adapter (`applyWSSHandler`) with an `AuthConfigError` naming the reason, before it reads a cookie or validates a session. The adapter passes its socket as `res` and builds the context once per connection, so a first visit failed with `internal` and a signed-in connection kept answering as the user after a sign-out, a password change or a revocation. WebSocket is not supported yet. The check refuses any response that cannot set headers, so tRPC's Fastify adapter (whose reply has no `setHeader`) is refused too: Fastify is not supported yet, as on the Nest adapter. The fetch adapter and the standalone, Express and nestjs-trpc (Express) adapters are unchanged.

  </details>

### Docs

- The bounded Redis client guidance changes only the README, the docs site and the example, so it releases nothing. ([#182](https://github.com/noctcore/auth/pull/182))

- The held address timing and restore notes change only the docs site, so they release nothing. ([#186](https://github.com/noctcore/auth/pull/186))

- The rotation and background poll follow-ups change only the docs site and the README, so they release nothing. ([#142](https://github.com/noctcore/auth/pull/142))

- The session doors note changes only the docs site, so it releases nothing. ([#185](https://github.com/noctcore/auth/pull/185))

## 0.7.0 (2026-11-21)

### New

- `@noctcore/auth-nestjs`, `@noctcore/auth-trpc`: Both adapters can now validate a request without counting it as activity, so a page that polls on a timer no longer keeps an idle session alive for its whole absolute lifetime. ([#134](https://github.com/noctcore/auth/pull/134))

  <details><summary>Details</summary>

  Both adapters can now validate a request without counting it as activity, so a page that polls on a timer no longer keeps an idle session alive for its whole absolute lifetime. The default is unchanged: every request touches.

  - NestJS: a new `touch` option on `AuthModule`, `true`, `false` or a predicate `(request) => boolean` over the request's method, path (a global prefix included, no query string) and headers. It runs before the one validation of the request. A request it marks passive is answered with its session and leaves `lastActiveAt` alone. New exported type `TouchRequest`.
  - tRPC: a new `touch` option on `createAuthContext`, `true`, `false` or a predicate `(path) => boolean` asked about each procedure path of the request, and a procedure meta `touch: false` (on `AuthProcedureMeta`). Both are read from the calls tRPC parsed before it built the context. A batch touches when any of its procedures is active, and a request whose adapter names no calls touches as before.
  - The CSRF checks and the guards' decisions do not change with the option, and the session is still validated once per request.

  </details>

- `@noctcore/auth-nestjs`, `@noctcore/auth-trpc`: Both adapters now hand the CSRF token to a client that cannot read the API's cookies, such as a desktop shell on its own scheme or a web app on another origin than the API. ([#135](https://github.com/noctcore/auth/pull/135))

  <details><summary>Details</summary>

  Both adapters now hand the CSRF token to a client that cannot read the API's cookies, such as a desktop shell on its own scheme or a web app on another origin than the API. Until now such a client had no token for its first sign-in, nor for any unsafe request after a restart with a persistent session.

  - NestJS: `SessionCookies.csrfToken(request, response)` returns `{ csrfToken }` for a `@Public()` GET route (for example `GET /csrf-token`). It is exactly the token `CsrfMiddleware` set or kept as the `csrf` cookie on that response, minting the pre-session and the cookie when missing, and it marks the response `Cache-Control: no-store`. It throws an `AuthConfigError` on an exempt path (which still mints nothing) and on an unsafe method.
  - tRPC: `ctx.auth.csrfToken()` returns `{ csrfToken }` in a public query sent with GET, with the same guarantees. It throws an `AuthConfigError` on a request with an unsafe method, on a streamed batch (`httpBatchStreamLink`) and in a subscription.
  - tRPC: `authResponseMeta(responseMeta)` wraps the app's `responseMeta` (or stands alone as `authResponseMeta()`) and keeps `Cache-Control: no-store` on every response that handed out a token, dropping these headers the app returned: `Cache-Control`, `Surrogate-Control`, `CDN-Cache-Control`, every `*-CDN-Cache-Control` (such as `Cloudflare-CDN-Cache-Control`), `X-Accel-Expires` and `Edge-Control`. A proxy-specific cache header outside this list is not touched; keep such rules off the token route. Without it, tRPC lets the headers `responseMeta` returns replace or join the `no-store` the call set, so a caching rule there (such as `s-maxage` on public queries, or a CDN or proxy cache header) could put the token in a shared cache. Pass it to every tRPC handler you create that serves the token query; on nestjs-trpc 2.14.0 and later that is `TRPCModule.forRoot({ trpc: { responseMeta: authResponseMeta(yours) } })`. Before 2.14.0 nestjs-trpc has no `responseMeta`, so nothing inside tRPC can replace the `no-store`: keep cache-setting middleware off the base path, or serve the token from Nest with `SessionCookies.csrfToken`.
  - NestJS: `no-store` does not reach a cache inside the app. Keep the token route out of `CacheInterceptor`, any other response cache, and any interceptor or middleware that sets `Cache-Control` after the handler.
  - The token stays bound to the session or pre-session and the cookie is still required next to it, and an unsafe request from an origin outside the allowlist is refused on its `Origin` and `Sec-Fetch-Site` whatever the token, and whatever the app's CORS lets a page read, so reading it from a response grants nothing a cross-site page could use. Attack tests A100 and A101 pin that.

  </details>

- `@noctcore/auth`: A new `previousSecret` option keeps the secret a rotation replaced (or several, newest first) for a grace window, so rotating `secret` no longer voids every pending code, trusted-device cookie, session handle and two-factor recovery code at once. ([#136](https://github.com/noctcore/auth/pull/136))

  <details><summary>Details</summary>

  A new `previousSecret` option keeps the secret a rotation replaced (or several, newest first) for a grace window, so rotating `secret` no longer voids every pending code, trusted-device cookie, session handle and two-factor recovery code at once. Without it, behaviour is unchanged.

  - Every key is derived from each secret. Signing, keyed hashing for storage and new cookies use only the current secret; verification tries the current key, then each previous one, in constant time per candidate. A code from before the rotation is still found and counts one attempt per try, a device cookie from before still lets a correct password through a lock (and the next sign-in writes a new one), a handle from before still revokes its session (the next list shows the new one), and a recovery code from before is still spent once. Invitations stored under the keyed hash used before 0.6 are found under a previous secret too.
  - Startup fails with `AuthConfigError` when a previous secret equals `secret` or another previous one, or is shorter than 32 bytes.
  - Plugin context: new `keyedHashes(purpose, message)` (the keyed hash under each secret, current first) and `matchesSessionHandle(sessionId, handle)`.
  - Remove `previousSecret` once the longest-lived value has expired: the trusted-device max age (30 days by default). Recovery codes never expire, so ask users to make a new set before removing it. The README walks through the procedure.

  </details>

### Docs

- The build guide template changes only the docs site, so it releases nothing. ([#129](https://github.com/noctcore/auth/pull/129))

- The configuration reference rework changes only the docs site, so it releases nothing. ([#130](https://github.com/noctcore/auth/pull/130))

- The learn diagrams pilot changes only the docs site, so it releases nothing. ([#128](https://github.com/noctcore/auth/pull/128))

## 0.6.0 (2026-11-19)

### Behaviour changes and actions needed

- `@noctcore/auth`: The `standard` (default) and `ascii` email policies take only a host name as the domain, as `unicode` does: letters, digits and inner hyphens per label (at most 63 characters), no empty label, and a last label that is not all digits. ([#127](https://github.com/noctcore/auth/pull/127))

  **Behaviour change:** a stored address whose domain is not a host name (an IPv4 address, an underscore or another character outside a host name, an empty label, a label that starts or ends with a hyphen or is longer than 63) can no longer sign in, reset or be found by address, and a pending invitation to it cannot be accepted. An outstanding email change or verification token that names such an address can no longer be redeemed either: the flows normalise the address again when the token is used and refuse it (they fail closed), so the user has to start the change or request a new mail with a valid address. Find such rows before upgrading and rewrite or remove them. In PostgreSQL, on your user table and on `AuthInvitation`:

  <details><summary>Details</summary>

  The `standard` (default) and `ascii` email policies take only a host name as the domain, as `unicode` does: letters, digits and inner hyphens per label (at most 63 characters), no empty label, and a last label that is not all digits. They used to check only for one inner dot, so `a@exa_mple.com`, `a@-example.com`, `a@example..com`, `a@127.0.0.1` and `a@127.1` were accepted; they are now answered `invalid_email`.

  ```sql
  SELECT id, email FROM users -- your user table
  WHERE split_part(email, '@', 2) !~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
     OR split_part(email, '@', 2) ~ '\.[0-9]+$';

  SELECT id, email FROM "AuthInvitation"
  WHERE split_part(email, '@', 2) !~ '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
     OR split_part(email, '@', 2) ~ '\.[0-9]+$';
  ```

  On another store, look for the rows where `auth.normalizeEmail(email)` is not exactly the stored email, which finds these too (see the configuration reference).

  Upgrade note for the `unicode` policy: what it accepts depends on the runtime's URL parser and Unicode tables (Node, Bun, an edge runtime), so uniqueness holds on one runtime, but an address stored under one runtime can be refused after a runtime upgrade that remaps one of its characters.

  Docs: `adoptLegacySessions` signals a lost adoption race on the store it returns, so pass that result directly to `createAuth`; a store of your own that wraps it hides the signal and the user is signed out again. Wrap the package's store before `adoptLegacySessions` instead.

  </details>

- `@noctcore/auth`, `@noctcore/auth-prisma`, `@noctcore/auth-trpc`: Email normalisation is now configurable with `email.normalize`. The default (`'standard'`) is unchanged and stores byte-identical spellings, so existing data keeps matching. ([#98](https://github.com/noctcore/auth/pull/98))

  **Action needed:** because lookups are now exact, a row whose email was written outside the flows (an import, an admin tool, a seed) in a spelling the normaliser would not produce is unreachable, even under the default policy: its owner can no longer sign in, reset or be found by address. Before upgrading, find the rows where the stored email differs from `auth.normalizeEmail(email)` (for the default policy, any row with uppercase letters, surrounding whitespace or a non-ASCII character), then rewrite them or merge duplicates.

  <details><summary>Details</summary>

  - `'ascii'`: the same spelling as the default, but an address with a non-ASCII character is answered with the new public code `email_not_ascii` (sign-in still answers `invalid_credentials`, with `email_not_ascii` as the audited reason). The tRPC adapter maps it to `BAD_REQUEST`.
  - `'unicode'`: keeps Unicode addresses. NFC, then lowercase of the domain and the local part (the Greek final sigma folded to the plain one in the local part, so case variants of a Greek address stay one account; a domain keeps a typed final sigma, as IDNA2008 does). Refuses invisible, bidi, control, unassigned and compatibility characters, punycode labels, any part that mixes scripts (the Chinese, Japanese and Korean mixes with Latin are allowed), the dotless i, the IPA Extensions block (U+0250 to U+02AF) and a combining dot above on i or j. So a letter from another script, an invisible character, a compatibility form or one of those Latin letters cannot make a lookalike account. There is no UTS 39 confusables check: an address written wholly in another script, or with another same-script lookalike, is accepted as a different account, and the verification mail to that mailbox is the backstop.
  - A function `(email) => string | null`: your own policy. It must be pure, deterministic and idempotent, and return a single plain address (exactly one `@`, non-empty parts, no whitespace, commas, angle brackets or control characters, at most 254 bytes). `createAuth` runs it over a sample at startup and refuses one that throws, returns something unusable, answers differently twice, is not idempotent or merges different mailboxes; on each call an address whose result is unusable or not a fixed point is refused and logged with the error's class name only.

  One resolved normaliser now serves every flow (register, login, password reset, email verification, email change, invitations), every stored address and every counter key. It is exposed as `auth.normalizeEmail(email)` for your own code and as `normalizeEmail` and `parseEmail` on the plugin context; the exported `normalizeEmail` stays the `standard` policy. An unknown policy name fails at startup.

  Lookups by address are now exact on the core's side for every policy: a user row whose stored email is not exactly the normalised address asked for counts as not found, so a store behind a case- or accent-insensitive collation cannot reach one account under several spellings with separate lockout and rate-limit keys. `userStoreConformance` gains the case "different spellings must not match", and the plugin context gains `findCredentialByEmail`. A binary or accent-sensitive collation on the email column is recommended (see the auth-prisma README).

  Changing the policy on a live database needs a data migration first: rows stored under the old policy no longer match. The package does not migrate data; see the configuration reference.

  </details>

### New

- `@noctcore/auth`, `@noctcore/auth-nestjs`, `@noctcore/auth-trpc`: The NestJS and tRPC adapters now work with a desktop shell served from its own scheme (such as `app://desktop`). ([#93](https://github.com/noctcore/auth/pull/93))

  <details><summary>Details</summary>

  - The CSRF cookie (`__Host-csrf`), the pre-session cookie (`__Host-presession`) and the blank cookie that clears a refused session take the session cookie's `SameSite` for the request's `Origin`, instead of a fixed `Lax`. A cookie written next to a new session takes that session cookie's own value. With the default `session.cookie.sameSite` (`'lax'`) nothing changes. An app that sets it to `'strict'`, `'none'` or a function now gets the same answer on these cookies too.
  - New `csrf.crossSiteOrigins` option in both adapters: exact origins whose cross-site requests are accepted. A listed origin passes the `Origin` check, and its `Sec-Fetch-Site: cross-site` requests pass the fetch-metadata check. The double-submit token is still required. Matching is exact (scheme, host and port). At boot, an entry fails if it is a wildcard, `null`, has no host, or carries a path, query, fragment or user info. The list is empty by default, so behaviour is unchanged until you name an origin. Trust a listed origin as much as your own: see the threat model.
  - Core: `resolveSameSite(config, origin)` gives the session cookie's `SameSite` for an origin (used by every cookie that travels with it), `verifyFetchSite` takes optional `origin` and `crossSiteOrigins` inputs, and `assertExactOrigins(origins, option)` checks an origin allowlist at boot. Each adapter also refuses `SameSite=None` when its cookies are not Secure, even if the cookie config claims they are.

  </details>

- `@noctcore/auth`: Hardens email normalisation after the 0.6 review. ([#122](https://github.com/noctcore/auth/pull/122))

  <details><summary>Details</summary>

  - Every policy now refuses the same characters: whitespace, control characters and every RFC 5322 special an address parser acts on besides the one `@`: `,` `;` `:` `<` `>` `(` `)` `"` `\` `[` `]`. This applies to the built-in `standard`, `ascii` and `unicode` policies and to a custom normaliser's output, so an accepted address is never a recipient list, group syntax, a comment the parser strips, a quoted local part or a domain literal.
  - Breaking for custom normalisers: one that passes a quoted local part through now fails the startup check (`"quoted"@example.com` is in the startup sample). Return `null` for an address with any of these characters.
  - Upgrade note: a stored address with any of these characters (possible before under `standard` and `ascii`) can no longer sign in by address. Find such rows (`WHERE email ~ '[],;:<>()"\\[]'` in PostgreSQL) and rewrite them.
  - The `unicode` policy takes a domain only when the URL parser keeps it exactly as typed: the domain has no port, path, query, fragment, credentials or percent escape, every label of its ASCII (punycode) form is letters, digits and inner hyphens (at most 63) and decodes back to exactly the label typed, so nothing UTS 46 would remap is accepted (an ideographic full stop for a dot, a Greek iota subscript, an old Cyrillic letter form, `127.1`), and a domain whose last label is all digits (an IPv4 address such as `127.0.0.1`) is refused. So `example.com:25`, `evil.com/x`, `ex%41mple.com`, `example.com(x)`, `exa_mple.com` and a domain with an ideographic full stop are refused.
  - The `unicode` policy refuses an input longer than 1016 characters before any Unicode normalisation; the 254-byte limit still applies to the result.
  - A custom normaliser that throws on the startup check for distinct mailboxes now fails `createAuth` with `AuthConfigError` (the original error as `cause`), like every other startup check.
  - When the user store returns a row whose stored email is not exactly the normalised address, the core still treats it as not found and now logs a warning with the user id, never the address, so rows written in another spelling show up in the logs. Behind a case- or accent-insensitive collation the warning repeats on every lookup of such a row and can be noisy until the rows are rewritten.

  </details>

- `@noctcore/auth`: Imported recovery codes (`importedRecoveryCodes` on the two-factor plugin) are rotated more carefully at login. ([#123](https://github.com/noctcore/auth/pull/123))

  <details><summary>Details</summary>

  Imported recovery codes (`importedRecoveryCodes` on the two-factor plugin) are rotated more carefully at login. The `recovery-code-used` mail and the audit row's `remaining` now count the new set (10) when the login replaced it, instead of the old codes that were just voided; a step-up or password change still reports the old count. Of two logins with two different imported codes racing within a challenge's lifetime, only one replaces the set and shows it, and the other gets its session with `recoveryCodes: null`, so no shown set is dead. A failure while replacing the set (the store is down) no longer leaves a session without a cookie: the session is returned with `recoveryCodes: null` and the failure is logged. When the count or the user lookup fails after the session exists, the audit row still goes out (without `remaining`) and so does the mail when the user was found; the `recovery-code-used` mail event's `remaining` is now `number | null`, null when the count could not be read, so handle null in your template. The option's docs now say that the hash also runs with `NO_SUCH_USER_ID` on refused paths, and that a throwing hash can be recorded as `malformed_recovery_code`.

  </details>

- `@noctcore/auth`: The two-factor plugin can accept recovery codes carried over from an app's earlier scheme. ([#112](https://github.com/noctcore/auth/pull/112))

  <details><summary>Details</summary>

  The two-factor plugin can accept recovery codes carried over from an app's earlier scheme. A migration script stores each user's unused hashes with the new `importedRecoveryCodeHashes` helper (it marks them as imported), and the new `importedRecoveryCodes: { hash }` option tells the plugin how a typed code was hashed (any deterministic hash, such as an unsalted SHA-256). An imported code is spent once, by the same atomic delete and in the same factor budget as the plugin's own codes, and its audit row carries `imported: true`. When one passes the login challenge and the session is issued, the user's whole set is replaced with new codes, which `verifyChallenge` returns in `recoveryCodes` to show once. A hash function that throws is logged and read as no match. Without the option nothing imported is accepted, and nothing changes for apps that do not use it. Codes hashed with a per-code salt cannot be looked up; the Build guide describes re-enrolling those users.

  </details>

- `@noctcore/auth`, `@noctcore/auth-prisma`: Invitations now survive a rotation of the server secret, and can opt into accepting without a session. ([#113](https://github.com/noctcore/auth/pull/113))

  <details><summary>Details</summary>

  - Invitation tokens are stored as a plain SHA-256 instead of an HMAC under a key derived from `secret`, like the reset and verification links (the token is 256 random bits, so a leaked table still holds no usable link). Rotating `secret` no longer voids pending invitations. Invitations created before this release are still found under their old hash until they expire (30 days at most), but a rotation still voids those. No migration is needed; the `AuthInvitation` model is unchanged (only its comment in `auth.prisma` is updated).
  - New option `acceptWithoutSession` (default `false`): `accept` then also takes `session: null`, and the token joins the account that holds the invited address. That address must be verified (an unverified account is refused and nothing is spent), the inviter is checked again, and no session is issued, so nobody is signed in by the link and no second factor is skipped. With the option off, `session: null` is refused with `forbidden` before the token is looked up. Anything but `true` or `false` is refused at startup. The accepted audit row carries `withoutSession: true`.
  - Rolling back: invitations created on this release are stored under the new hash, which 0.5 does not look up, so after a rollback to 0.5 they answer `invalid_token` and must be revoked and sent again. Invitations created on 0.5 keep working in both directions.
  - The docs now cover moving an account from one scope to another through an invitation: accepting into an account that belongs elsewhere is allowed, and `onAccept` decides whether it adds a seat or moves the account.

  </details>

- `@noctcore/auth`, `@noctcore/auth-nestjs`, `@noctcore/auth-trpc`: A request that loses the race to adopt a legacy session (`adoptLegacySessions`) no longer signs the user out. ([#124](https://github.com/noctcore/auth/pull/124))

  <details><summary>Details</summary>

  A request that loses the race to adopt a legacy session (`adoptLegacySessions`) no longer signs the user out. Its refusal now carries the reason `session_adopting` (the new `adopting` session refusal) instead of `session_unknown`, and the new `clearsSessionCookie(result)` is false for it, so the NestJS CSRF middleware and the tRPC context keep the cookie and the next request finds the session the winning request wrote. Both adapters now decide whether to clear the session cookie through `clearsSessionCookie`. While the wrapper is installed, every token neither store knows is refused this way, so its cookie is kept until the user signs in again or the wrapper is removed; a malformed token and an old record the wrapper drops still clear it.

  </details>

- `@noctcore/auth`: New `adoptLegacySessions(store, { take, maxTtl })` wraps a session store so an app switching to the package keeps its users signed in. ([#114](https://github.com/noctcore/auth/pull/114))

  <details><summary>Details</summary>

  New `adoptLegacySessions(store, { take, maxTtl })` wraps a session store so an app switching to the package keeps its users signed in. A session the store does not hold is taken once from the app's own store (removed as it is read), written in the package's format and served from the package's store from then on. A request that loses the race for one cookie looks for the winner's session once more after 50 ms and is refused if it is still missing. The adopted session carries revocation epoch 0, so a password change or sign-out everywhere since the switch refuses an old session presented later; its expiry never passes the old one or `maxTtl` after its creation; expired, future-dated and malformed records are dropped. Report `createdAt` as `authenticatedAt` unless the old store recorded a later sign-in, since it grants fresh-auth standing. See "Switching from your own sessions" in the store adapter guide.

  </details>

- `@noctcore/auth`, `@noctcore/auth-trpc`: Add two opt-in lockout options, both off by default, so the default lockout (a capped temporary lock answered like a wrong password) is unchanged. ([#96](https://github.com/noctcore/auth/pull/96))

  <details><summary>Details</summary>

  - `throttle.lockout.permanent: { afterLocks, trustedDevices? }`: after `afterLocks` temporary locks in a row (a successful sign-in or a completed password reset resets the count), the next lock holds until an admin lifts it with the new `auth.lockout.clear({ email | userId, meta })`; `auth.lockout.inspect` reads the state. A password reset does not lift it. The lock is kept under the user id, so it follows the account through an email change; a lock on an address with no account is cleared when someone signs up on it. A permanent lock ends the account's sessions (`onSessionsRevoked` hears `locked-permanently`), writes an `account.locked_permanently` audit row, mails the owner a `lockout` mail with `permanent: true`, and runs the new `onPermanentLock` hook. With `trustedDevices` (the default) the owner's device cookie still gets through and no session may change the email; with `trustedDevices: false` every session and device cookie ends and every session door is refused until the clear, session validation included, so a session the background revocation failed to end is refused on its next request. Trade-off: anyone who knows an address can lock its owner out on purpose, so pair it with a captcha and per-IP rate limits.
  - `throttle.lockout.revealLocked`: login answers the new public code `account_locked` (with `retryAfterSeconds` for a temporary lock) instead of `invalid_credentials` while the address is locked. Trade-off: the answer tells anyone that the address is locked and when it lifts, an enumeration signal the generic answer does not give.

  `AuthErrorCode` gains `account_locked`; code that switches exhaustively over it needs a case. `@noctcore/auth-trpc` maps it to `FORBIDDEN`. The counter store conformance suite gains a case for the far-future expiry the permanent tier stores its marker with.

  </details>

- `@noctcore/auth`: `pwnedPasswords()` now says why it returned `unavailable`. ([#106](https://github.com/noctcore/auth/pull/106))

  <details><summary>Details</summary>

  `pwnedPasswords()` now says why it returned `unavailable`. The checker it returns gains `check(password)`, which checks exactly like calling it and returns the verdict with its cause, and the new `onResult` option is called with that outcome for every check (clean, breached and unavailable), so an operator can log or count a timeout apart from a changed response format. An `unavailable` outcome holds a `reason`: `timeout`, `network-error`, `http-status` (with the `status` code) or `unparsable-body`. Outcomes never carry the password, its hash or the hash prefix. The hook is not awaited and cannot change the verdict (the outcome is frozen); a hook that throws or rejects is reported to the new `logger` option (silent by default) with its message only.

  Additive: the function still answers `clean`, `breached` or `unavailable`, a custom `breachCheck` function keeps working, and an outage still accepts the password unchecked.

  </details>

- `@noctcore/auth`, `@noctcore/auth-redis`: Sessions evicted by the per-user cap (`session.maxPerUser`) are now reported exactly once, so apps can close their sockets and drop their caches. ([#99](https://github.com/noctcore/auth/pull/99))

  <details><summary>Details</summary>

  - `IssuedSession` has two new fields: `evictedHandles`, the public handles of the user's older sessions that issuing this one deleted (the names `sessions.list` showed, safe to send to a client), and `evicted`, the same sessions' store keys, for server-side use only. Both are oldest first and empty when nothing was evicted. Every flow that returns an issued session (`login`, `register`, `reauthenticate`, `changePassword`, `sessions.revokeOthers`, email verification and change, the two-factor and invitation flows) carries them. `onSessionsRevoked` fires with reason `evicted`, the store keys as `sessionIds` and the handles as `sessionHandles`, like every other reason; a hook that throws is logged and the sign-in still succeeds.
  - Sign-ins racing at the cap no longer report one evicted session twice, and an eviction racing a sign-out or a revocation of the same session reports it under one reason only: the call whose delete removed a session reports it. `logout`, `sessions.revoke`, `sessions.revokeAll`, revoke-others and the other revoke-all reasons now report (to the hook and in their answer) only the sessions their own delete removed. `onSessionsRevoked` is awaited on the sign-in that evicts: keep it fast.
  - `SessionStore.delete` may now return the ids it removed (`Promise<void | readonly string[]>`). The memory and Redis stores do. A custom store that returns nothing keeps working, and the cap then reports every id it chose, as before. A store whose `delete` returns something else (a count, say) is treated the same way. The store conformance suite has three new cases for the returned ids and the races; a store whose `delete` returns nothing fails them with a message, or passes `deleteReportsRemoved: false` to list them as skipped.

  </details>

- `@noctcore/auth`, `@noctcore/auth-trpc`: `sessions.list` no longer returns the session's store key. ([#100](https://github.com/noctcore/auth/pull/100))

  <details><summary>Details</summary>

  `sessions.list` no longer returns the session's store key. Each entry now carries a public `handle` in place of `id`: an HMAC-SHA-256 of the store key under a key derived from the server secret, as 43 characters of unpadded base64url, so a page that shows the list (or anything that reads it) never learns a store key, and a leaked store cannot be matched against handles without the secret. `sessions.revoke` takes `{ session, handle, meta }` and looks the handle up among the caller's own live sessions only; a handle it does not find (garbage, a raw store key, a gone session or another user's) answers `{ revoked: false }`, always the same. Another device still needs a fresh password proof, asked before any lookup.

  `onSessionsRevoked` now also receives `sessionHandles`, the same sessions' handles in the order of `sessionIds`, for every reason (`evicted` included), so apps can match revocations against the list. The new `auth.sessions.handle(sessionId)` (and `sessionHandle` on the plugin context) maps a store key you hold on the server to its handle. Rotating the server secret changes every handle; sessions survive it.

  `@noctcore/auth-trpc`: `sessionSummaryOutput` has `handle` in place of `id` and strips a store key a procedure returns, and `revokeSessionInput` is `{ handle }`.

  Migration (a breaking change to a public shape): rename `id` to `handle` in your session list and revoke routes and in any client code, and drop session ids a client stored, since revoke no longer accepts a store key: list again and use the handles it returns. See "Session handles" on the Sessions and expiry page.

  </details>

- `@noctcore/auth`: Add `emailVerification.linkWithoutSession`, an opt-in that also accepts a valid verification link opened without a session (on another device, or after the session expired). ([#97](https://github.com/noctcore/auth/pull/97))

  <details><summary>Details</summary>

  Add `emailVerification.linkWithoutSession`, an opt-in that also accepts a valid verification link opened without a session (on another device, or after the session expired). The link stays single-use, expiring and bound to the address it was sent to; it verifies the address and revokes every session of the account, but never signs anyone in. A session of another account is still refused. The default is unchanged: a link counts only in a signed-in session of the same account. Setting the option with code verification, or to anything but `true` or `false`, is refused at startup. With the option on, keep the token in the URL fragment and verify only on a POST from a click, so a mail scanner that fetches the link verifies nothing; the docs cover the trade-off.

  </details>

- `@noctcore/auth-trpc`: `rateLimited` in the tRPC adapter can now count per signed-in user, take named tiers and skip exempt procedures. Counting per client IP stays the default. ([#110](https://github.com/noctcore/auth/pull/110))

  <details><summary>Details</summary>

  - A rule with `keyBy: 'user'` counts a signed-in caller by user, across IPs. The user comes only from the session the core accepted; a call with no session or with a refused cookie counts by its client IP. The counter key holds the core's keyed hash of the user id (an HMAC under a key derived from the server secret), never the id or a plain hash of it.
  - `createAuthMiddlewares(t, { rateLimits })` takes named rules, checked at boot. `rateLimited(name, 'tier')` picks one (tier names are typed, an unknown one throws); without a rule, `rateLimited(name)` takes the tier named `name`, then the `default` tier, then 10 a minute as before.
  - A procedure whose meta says `rateLimit: 'exempt'` is never counted, also by a limit on its base procedure. Add `RateLimitMeta` to your meta type. The nestjs-trpc `RateLimitMiddleware` reads the same meta and takes `keyBy`.
  - `TrpcAuth['context']` now needs `keyedHash(purpose, message)`. The object `createAuth` returns has it; a hand-made stand-in must add it.
  - New exported types: `AuthMiddlewareOptions`, `RateLimitKeyBy`, `RateLimitMeta`, `TrpcRateLimitRule`.

  </details>

- `@noctcore/auth`, `@noctcore/auth-nestjs`, `@noctcore/auth-trpc`: Trust proxies by address, and read the client IP from an edge header through a trusted hop. ([#94](https://github.com/noctcore/auth/pull/94))

  <details><summary>Details</summary>

  - `trustedHops` (in `clientIp` and in both adapters) also takes a list of proxy addresses, CIDR ranges and the Express presets `loopback`, `linklocal` and `uniquelocal`, which expand to the same ranges Express uses. With a list, `X-Forwarded-For` is read only when the socket address is inside it, and the first address outside it, from the right, is the client. `resolveTrustedProxies` checks and expands a list and refuses an unknown name, a malformed range or a range that holds every address (such as `0.0.0.0/0`); on the request path such a list trusts nothing instead of throwing. An IPv6 zone id on the socket address is dropped before matching. `isTrustedAddress`, `resolveTrustedHops`, `resolveClientIpHeader`, `TRUST_PROXY_PRESETS` and the `TrustedHops` type are exported too.
  - New opt-in `clientIpHeader` option in the NestJS and tRPC adapters (and `trustedHeader` in `clientIp`), such as `cf-connecting-ip`. It needs `trustedHops` as a proxy list naming the edge (it is refused at boot with a hop count, which never checks the socket address), and the header wins only when the socket address is inside that list and the value is exactly one valid IP; otherwise the `X-Forwarded-For` rule decides. Off by default, so nothing changes until it is set.
  - `trustedHopsFromEnv` and `configureTrustProxy` accept a `TRUST_PROXY` list such as `loopback, 10.0.0.0/8` and return it with the presets expanded (their return type is now `TrustedHops`, a number or a list); `configureTrustProxy` sets the same list on Express.

  </details>

- `@noctcore/auth`: `turnstile()` now says why. ([#101](https://github.com/noctcore/auth/pull/101))

  <details><summary>Details</summary>

  `turnstile()` now says why. The verifier it returns gains `check(token, context)`, which verifies exactly like `verify` and returns the verdict with its cause, and the new `onResult` option is called with that outcome for every verification (pass, reject and unavailable), so an operator can log or count outages apart from misconfigurations. An outcome holds `verdict`, `door`, the `errorCodes` siteverify answered with, and a `reason`: for `unavailable`, one of `timeout`, `network-error`, `http-status` (with the `status` code), `unparsable-body` or `provider-error` (Cloudflare's `internal-error`); for `reject`, one of `missing-token`, `token-too-long`, `provider-refused`, `hostname-mismatch` or `action-mismatch`. Outcomes never carry the token or the secret. The hook is not awaited and cannot change the verdict (the outcome is frozen); a hook that throws or rejects is reported to the new `logger` option (silent by default) with its message only; if that log call throws too, the failure is dropped and the verdict still stands. Keep a synchronous hook cheap: it still runs on the request path.

  Logging a caught error no longer throws when the thrown value has no usable `toString` (a null-prototype object, a throwing getter): the log line reads `unprintable error` instead.

  Additive: `verify` answers as before, an outage still refuses the request, and the `unavailable` reasons are a shared `UnavailableReason` type (with `UnavailableOutcome` and `OutcomeHook`) for other provider checks to reuse.

  </details>

- `@noctcore/auth`, `@noctcore/auth-nestjs`, `@noctcore/auth-trpc`: The two-factor plugin takes an `enforcement` option: a per-user policy, `({ user }) => { required, graceEndsAt? }`, so an app can require a factor of a tenant's existing users with a grace window. ([#111](https://github.com/noctcore/auth/pull/111))

  <details><summary>Details</summary>

  The two-factor plugin takes an `enforcement` option: a per-user policy, `({ user }) => { required, graceEndsAt? }`, so an app can require a factor of a tenant's existing users with a grace window. It is checked on every validated request, never stored, so a policy change or a closing window applies without a new sign-in. In the window the session carries `twoFactor: { state: 'grace', graceEndsAt }`; after it the user still signs in, but the session is `twoFactor: { state: 'enrollment-only' }` and the adapters let it reach only the routes marked for enrollment. A policy that throws reads as enrollment-only. `auth.twoFactor.sweepUnenrolled({ userIds })` revokes the sessions of users past their window without a factor (reason `two-factor-required`), and `status` reports the standing as `enforcement`. `enforcement` replaces `required`: pass one or the other.

  The core adds the `sessionStanding` hook, the `ValidatedSession`, `SessionStanding` and `TwoFactorStanding` types (`validateRequest` now returns a `ValidatedSession`), and the `two_factor_enrollment_required` error code. An app with an exhaustive map over `AuthErrorCode` needs an entry for it.

  `@noctcore/auth-nestjs`: `@TwoFactorEnrollment()` marks a route or controller an enrollment-only session may reach; the guard refuses it elsewhere with 403 `two_factor_enrollment_required`. `describeRoutes` reports `twoFactorEnrollment`.

  `@noctcore/auth-trpc`: `authed` (and `role`, `freshAuth` and `AuthGuardMiddleware`) refuse an enrollment-only session with `FORBIDDEN` `two_factor_enrollment_required` unless the procedure's meta says `twoFactorEnrollment: true`; the new `AuthProcedureMeta` type names the meta keys the adapter reads.

  </details>

### Fixes

- `@noctcore/auth`: `hexDigestsEqual` and `secretsEqual` compare through Node's `crypto.timingSafeEqual` where the runtime has it (Node 22.3 and later, Bun, Deno), found through `process.getBuiltinModule` so that bundles for other runtimes never import `node:crypto`. ([#92](https://github.com/noctcore/auth/pull/92))

  <details><summary>Details</summary>

  `hexDigestsEqual` and `secretsEqual` compare through Node's `crypto.timingSafeEqual` where the runtime has it (Node 22.3 and later, Bun, Deno), found through `process.getBuiltinModule` so that bundles for other runtimes never import `node:crypto`. Everywhere else they keep the JavaScript loop. The answers are the same as before for equal, unequal and different-length input, and a length mismatch is still refused before any comparison runs.

  </details>

- `@noctcore/auth`: `createAuth` now refuses a fixed `session.cookie.sameSite: 'none'` with `secure: false` when it starts, with the same `AuthConfigError` ('SameSite=None requires a Secure cookie') that a cookie build raised at the first sign-in. ([#107](https://github.com/noctcore/auth/pull/107))

  <details><summary>Details</summary>

  `createAuth` now refuses a fixed `session.cookie.sameSite: 'none'` with `secure: false` when it starts, with the same `AuthConfigError` ('SameSite=None requires a Secure cookie') that a cookie build raised at the first sign-in. A deploy with that setting no longer boots and fails on its first request. A function-valued `sameSite` cannot be checked without a request, so it is still refused when a cookie is built. The other combinations (`'none'` with the default Secure, `'lax'` or `'strict'` with `secure: false`) start as before.

  </details>

- `@noctcore/auth`: Two-factor enforcement is tidier. ([#125](https://github.com/noctcore/auth/pull/125))

  <details><summary>Details</summary>

  Two-factor enforcement is tidier. `sweepUnenrolled` reads the factor, the user and the policy again right before it revokes a user's sessions, so a user who enrolled (or whose rule changed) during the sweep is no longer signed out. `status` asks a custom `enforcement` function once and derives `required` and `enforcement` from that one answer. The tenant policy example in the Build guide now expires its cache entries and bounds its size.

  </details>

### Docs

- Correct when the password reset mail budget is spent and move the secret rotation effects out of the configuration table. No release needed. ([#121](https://github.com/noctcore/auth/pull/121))

- Document that a dropped or failed mail still spends the per-account mail budget. No release needed. ([#108](https://github.com/noctcore/auth/pull/108))

- Fix a dead further-reading link in the docs site. No release needed. ([#74](https://github.com/noctcore/auth/pull/74))

- Link the live docs site from the package README. No release needed. ([#73](https://github.com/noctcore/auth/pull/73))

## 0.5.0 (2026-11-17)

### Behaviour changes and actions needed

- `@noctcore/auth`: Every door that needs fresh authentication now reads it from the live session in the store, not from the session object the caller passes: revoking another device (`sessions.revoke`), starting and confirming a second-factor enrollment, and the two-factor `requireStepUp` check. ([#70](https://github.com/noctcore/auth/pull/70))

  **Behaviour change:** at these doors, a session that has expired, gone idle, been revoked or been rotated away now gets `session_expired` instead of being judged on the object passed in. For example, `requireStepUp` on a session replaced by `reauthenticate` used to pass on the old object's proof.

  <details><summary>Details</summary>

  Every door that needs fresh authentication now reads it from the live session in the store, not from the session object the caller passes: revoking another device (`sessions.revoke`), starting and confirming a second-factor enrollment, and the two-factor `requireStepUp` check. `sessions.revokeOthers` already did this. A hand-built or copied session object claiming a recent `authenticatedAt` is refused with `fresh_auth_required`.

  Plugins get the same check as `context.requireFreshLiveSession(session)`. It answers `session_expired` unless the session is live and still the same user's, then `fresh_auth_required` as `requireFreshAuth` does, and returns the live copy.

  </details>

- `@noctcore/auth`, `@noctcore/auth-prisma`: Sign-up no longer waits on the work that differs between a taken and a new address. ([#65](https://github.com/noctcore/auth/pull/65))

  **Behaviour change:** `auth.register` resolves before the verification mail is handed to the mailer and before the sign-up audit event is written. A test that reads the mail or the audit trail right after sign-up has to wait for them. A token store that fails while sign-up writes the verification code, or a user store that fails on the owner lookup, no longer fails the request. The error is logged as `Background task failed: verification mail` or `Background task failed: existing address notice`, and the user can ask for another verification mail.

  <details><summary>Details</summary>

  Sign-up no longer waits on the work that differs between a taken and a new address. The answer waits on the door limit, the password hash and one insert; after that, a taken address's owner lookup, `account-exists` mail and `register.existing` audit event, and a new address's `register.created` audit event, verification token and `verify-email` mail, run in the background. On Postgres and Redis the taken path used to answer a few milliseconds slower, enough for `bun run bench:timing:stores` to tell the paths apart.

  On PostgreSQL and CockroachDB, the Prisma user store inserts through `createManyAndReturn` with `skipDuplicates`, so a taken address is a skipped insert instead of a failed statement. On PostgreSQL through `@prisma/adapter-pg`, a failed statement made the next query about 3 ms slower. Everywhere else the store keeps the old insert, where a unique violation answers `null`: on delegates without `createManyAndReturn` (MySQL, SQL Server), and where Prisma refuses the bulk insert with a validation error (SQLite, which has no `skipDuplicates`, and a `createData` or `select` with nested writes or relations). The store falls back on the first refusal and remembers it, so no existing setup breaks.

  </details>

- `@noctcore/auth-trpc`: Only one procedure per HTTP request can write cookies. ([#69](https://github.com/noctcore/auth/pull/69))

  **Behaviour change:** a client that batched two cookie-writing mutations (for example with `httpBatchLink`) now gets an error for one of them. Send session-writing mutations one per request, with `httpLink` (through `splitLink`, as the docs show). Procedures without the marker share a batch as before.

  <details><summary>Details</summary>

  Only one procedure per HTTP request can write cookies. Every procedure of a tRPC batch shares `ctx.auth`, so two session-writing procedures in one batch (two sign-ins, or a sign-in and a rotation) used to both run: the browser kept the cookie written last, and the other session stayed valid with no browser holding it. Now the first procedure to reach `writesCookies` (or `WritesCookiesMiddleware` on nestjs-trpc) claims the request, and any other marked procedure in the same batch is refused with an `AuthConfigError` before its flow runs. The client sees `internal`. As a backstop, a second `setSession`, `signOut` or `clearSession` call in one request throws before writing.

  </details>

### New

- `@noctcore/auth`, `@noctcore/auth-nestjs`: Background work (every mail, lock notices, and a password reset job run without `passwordReset.enqueue`) now goes through one runner, configured with the new optional `background` option of `createAuth`: ([#67](https://github.com/noctcore/auth/pull/67))

  <details><summary>Details</summary>

  - `background.waitUntil(promise)` receives each task's promise as the task starts, so runtimes that freeze the instance after the response (Vercel, Cloudflare Workers) can keep mail sends alive. The promise never rejects.
  - `auth.flush()` resolves once no background task is left that has neither settled nor timed out, tasks started while it waits included. Await it on graceful shutdown of a long-lived process, before closing your connections. Pass `{ timeout }` to give up after that long; whatever is still running is logged as `Background flush stopped waiting` and left running. `AuthModule` from `@noctcore/auth-nestjs` now does this in `beforeApplicationShutdown`, bounded by its new `shutdownTimeout` option (default `'10s'`), so a mailer that never settles cannot hang `app.close()` or SIGTERM.
  - `background.timeout` stops waiting on a task that runs past it, so `flush` and `waitUntil` no longer wait for it. The task is logged as `Background task timed out: <label>`. A promise cannot be cancelled, so the task keeps running.
  - `background.maxPending` refuses to start a new task while that many are still running, timed out or not. The dropped task is logged as `Background task dropped: <label>`, with the user id when there is one. This bounds memory when a mailer hangs instead of failing.

  Timeouts and drops are counted on `metrics` as `auth_background_task` (exported as `BACKGROUND_METRIC`), with `task` and `outcome` labels. All three options are off by default, and behaviour without them is unchanged. One small exception: a detached reset job that throws is now logged as `Background task failed: password reset job` instead of `Detached password reset job failed`.

  Task labels, as they appear in these logs and in the `task` label of the metric:

  - `mail <type>` (such as `mail lockout` or `mail password-reset`): one per mail, capped.
  - `verification mail`: a sign-up's verification code and mail, capped.
  - `audit <type>`: the `register.created` and `account.locked` rows, uncapped.
  - `existing address notice`: the owner lookup and the `register.existing` row of a sign-up with a taken address, uncapped; its mail is a `mail account-exists` task.
  - `password reset job`: a reset job run without `enqueue`, uncapped; its mail is a `mail password-reset` or `mail password-reset-code` task.

  The `lockout notice` label is gone: a lock notice is now an `audit account.locked` task plus a `mail lockout` task, so the mail no longer waits for the audit write, and a failure that was logged as `Background task failed: lockout notice` is now logged under one of those two labels (a failed send still as `Mailer failed`). Update any alert that matches the old label. A reset job run by your queue worker through `auth.jobs.processPasswordReset` hands the mail to the mailer and returns, as before. Drops, timeouts and failures go to the configured `logger`, which is silent by default.

  Under `maxPending` only mail is dropped, plus the `email.verification_sent` row of a dropped verification mail (a dropped mail was not sent). Every other audit row written off the response path (`register.created`, `register.existing`, `account.locked`, `password.reset_request_ignored`) is in a task the cap never drops and never counts. Those tasks take no slots, so a hung audit sink, or a user store that hangs during the lookup of a taken-address sign-up or a detached reset job, still grows memory as before.

  </details>

- `@noctcore/auth`, `@noctcore/auth-prisma`: Add email change with a revert link: `requestEmailChange`, `confirmEmailChangeCode`, `confirmEmailChangeLink` and `revertEmailChange`. ([#63](https://github.com/noctcore/auth/pull/63))

  <details><summary>Details</summary>

  - A request needs a live session with a credential proof inside `session.freshAuthAge`, then runs the new `beforeEmailChange` hooks. The two-factor plugin uses that hook: with a confirmed factor, the request needs a step-up held by the session or a code in `secondFactor`.
  - An 8-digit code (or, with `emailChange.kind: 'link'` and `urls.confirmEmailChange`, a link) goes to the new address. A taken address, or one held for another account, gets the same answer after the same store calls, and its owner gets an `email-change-in-use` mail instead. A confirm needs a live session of the same account. A pending change dies on a password change or reset and on signing out of other devices or everywhere.
  - A confirmed change voids reset and verification tokens and writes the revert link before it moves the address in one compare-and-set, marks it verified, revokes every session (re-issuing the caller's with the new re-issue via `email-changed`), and mails the old address `email-changed` with a revert link valid for `emailChange.revertTtl` (7 days, the minimum). While that link lives, the old address is held for the account: sign-up on it answers as for a taken address, and so do other accounts' changes to it.
  - A revert restores the old address and removes the password in one write, revokes every session, voids reset, verification and change tokens, keeps second factors (an owner who cannot pass one an intruder enrolled needs support), blocks the lost address for this account for `emailChange.blockAfterRevert` (30 days), and writes `email.change_reverted` with `review: true`. If the old address has an account anyway, it removes the password and sessions, answers `email_in_use`, and locks the account out: no session is issued for it, reset requests send nothing and reset links are refused, until the owner's link (kept alive as long) finishes or support calls the new `auth.clearEmailRevertLockout`, which also voids the revert link and the hold; it never lapses on its own. A revert link refuses once the account no longer names the address the change moved it to. New `auth.isAddressHeld(email)` for an app's own user-creating paths. No new change starts while a revert link lives, and password changes and resets do not void it.
  - New optional `UserStore.changeEmail`, returning `'changed' | 'taken' | 'stale'`, with conformance cases in `userStoreConformance` and an implementation in `MemoryUserStore` and `PrismaUserStore`. The flows need it and `urls.revertEmailChange`, and throw `AuthConfigError` without them. No schema change.
  - New mail events `email-change-confirm`, `email-change-in-use`, `email-changed` and `email-change-reverted`, and new `email.change_*` audit event types. A mailer or audit sink that switches over every type with a `never` check needs cases for them.
  - New doors `email-change-request`, `email-change-address`, `email-change` and `email-change-revert`; new revocation reasons `email-changed` and `email-reverted`; `OneTimeTokens.findLive`, `putKeyed`, `findKeyed` and `extendLink`; the `email.revert_lockout_cleared` audit event type.
  - `resetPassword` now checks the new password against the policy, then runs `beforePasswordReset`, and only then hashes, so a hook's refusal costs no hash. `AuthCore.checkNewPassword` and `hashCheckedPassword` split `hashNewPassword` for flows that run hooks between the two.

  </details>

- `@noctcore/auth-prisma`, `@noctcore/auth-redis`: Add stores for the invitations plugin: `RedisInvitationStore` in `@noctcore/auth-redis` (keys under `inv:`, each with a TTL at the invitation's expiry, create and consume each one Lua script) and `PrismaInvitationStore` in `@noctcore/auth-prisma`, which needs the new `AuthInvitation` model in `prisma/auth.prisma` and the client, for the transaction that replaces an expired invitation. ([#71](https://github.com/noctcore/auth/pull/71))

  <details><summary>Details</summary>

  Add stores for the invitations plugin: `RedisInvitationStore` in `@noctcore/auth-redis` (keys under `inv:`, each with a TTL at the invitation's expiry, create and consume each one Lua script) and `PrismaInvitationStore` in `@noctcore/auth-prisma`, which needs the new `AuthInvitation` model in `prisma/auth.prisma` and the client, for the transaction that replaces an expired invitation. Both pass `invitationStoreConformance`, including its concurrent consume and create cases, against Redis and PostgreSQL.

  </details>

- `@noctcore/auth`: Add the invitations plugin, `@noctcore/auth/invitations`, with flows under `auth.invitations` (`create`, `list`, `revoke`, `accept`, `register`). ([#71](https://github.com/noctcore/auth/pull/71))

  <details><summary>Details</summary>

  Add the invitations plugin, `@noctcore/auth/invitations`, with flows under `auth.invitations` (`create`, `list`, `revoke`, `accept`, `register`). Tokens are 256 random bits, stored only as a keyed hash, single use (spent atomically by the store), bound to the invited address and expiring after 7 days by default (at most 30). `accept` needs a session whose verified address is the invited one and issues no session; `register` creates an account only for an address that has none, marks it verified and issues its session through `issueSession` with `via: 'invitation'`, so the two-factor plugin still applies. The plugin refuses to start without `authorize`, asks it on every create, list and revoke and again for the inviter on accept, deletes an inviter's pending invitations when all their sessions are revoked, keeps one live invitation per scope and address, and limits creates per address, per inviter and per IP. `create` never reads the invited address from the user store.

  - New store port `InvitationStore`, with `invitationStoreConformance` and `MemoryInvitationStore` in `@noctcore/auth/testing`.
  - New mail event `invitation`, the first without a `userId`. A mailer that switches over every type with a `never` check needs a case for it.
  - New audit event types `invitation.created`, `invitation.deduplicated`, `invitation.revoked`, `invitation.accepted` and `invitation.refused`. An audit sink that switches over every type with a `never` check needs cases for them.
  - `revokeAllSessions` on the plugin context takes an optional `{ scope }`, passed to `onSessionsRevoked` as `scope`; the membership plugin names the scope of the change. Revoking every session deletes the inviter's invitations, only in that scope when one is named and in every scope otherwise; `two-factor-enabled` keeps them, like `revoke-others`.

  </details>

- `@noctcore/auth`, `@noctcore/auth-trpc`: Add the membership plugin, `@noctcore/auth/membership`, with flows under `auth.membership` (`add`, `changeRole`, `remove`): nobody acts on themselves (`self_target`, by user id), the last member holding an admin role in a scope can be neither demoted nor removed (`last_admin`, decided atomically by the store), the actor's right is read from the store on every call (`canManage`, default: the actor holds an admin role), and every flow first reads the acting session live from the store. ([#64](https://github.com/noctcore/auth/pull/64))

  <details><summary>Details</summary>

  Add the membership plugin, `@noctcore/auth/membership`, with flows under `auth.membership` (`add`, `changeRole`, `remove`): nobody acts on themselves (`self_target`, by user id), the last member holding an admin role in a scope can be neither demoted nor removed (`last_admin`, decided atomically by the store), the actor's right is read from the store on every call (`canManage`, default: the actor holds an admin role), and every flow first reads the acting session live from the store. Session revocation is opt-in (`revokeSessionsOnChange`, default false) for apps that copy roles into sessions: then an attempted role change to another role, or a removal, revokes every session of the member through the epoch fence (revocation reason `membership-changed`), before and after the write, so an attempt the store refuses (`last_admin`, a stale or missing target) has still revoked them, while adding a member and setting the role a member already holds never revoke. The guards fail closed. The plugin does not scope data.

  - New store port `MembershipStore`, with `membershipStoreConformance` and `MemoryMembershipStore` in `@noctcore/auth/testing`.
  - New public error codes `self_target` and `last_admin`. `AUTH_ERROR_TRPC_CODES` in `@noctcore/auth-trpc` maps them to `FORBIDDEN` and `CONFLICT`. Code that switches over every `AuthErrorCode` with a `never` check needs cases for them.
  - New audit event types `membership.added`, `membership.role_changed`, `membership.removed` and `membership.refused`. An audit sink that switches over every type with a `never` check needs cases for them.
  - `SessionAccess` (the plugin context's `sessions`) gains `findActive(id)`, a read of a live session by id, so a plugin can check that the session it was handed is still live. It cannot mint or re-issue anything.

  </details>

- `@noctcore/auth-prisma`, `@noctcore/auth-redis`: Add stores for the membership plugin: `RedisMembershipStore` in `@noctcore/auth-redis` (one hash per scope under `ms:<scope>`, guarded writes in one Lua script) and `PrismaMembershipStore` in `@noctcore/auth-prisma`, which needs the two new models in `prisma/auth.prisma` (`AuthMember`, `AuthMemberScope`) and the client, for the version-guarded transaction behind every role change and removal. ([#64](https://github.com/noctcore/auth/pull/64))

  <details><summary>Details</summary>

  Add stores for the membership plugin: `RedisMembershipStore` in `@noctcore/auth-redis` (one hash per scope under `ms:<scope>`, guarded writes in one Lua script) and `PrismaMembershipStore` in `@noctcore/auth-prisma`, which needs the two new models in `prisma/auth.prisma` (`AuthMember`, `AuthMemberScope`) and the client, for the version-guarded transaction behind every role change and removal. Both pass `membershipStoreConformance`, including its concurrent last-admin cases, against Redis and PostgreSQL.

  </details>

- `@noctcore/auth-prisma`: `PrismaUserStore` (and `prismaStores`) take an optional `logger`. ([#67](https://github.com/noctcore/auth/pull/67))

  <details><summary>Details</summary>

  `PrismaUserStore` (and `prismaStores`) take an optional `logger`. When Prisma refuses the skipped insert at sign-up (SQLite, a `createData` with nested writes) and the store switches to `create` for good, it warns once through that logger instead of switching silently. The warning carries no error text, because a Prisma validation message prints the whole call, the password hash included.

  </details>

### Fixes

- `@noctcore/auth`: The lockout backoff now rises one step per lock, not one step per request that crosses the limit. ([#62](https://github.com/noctcore/auth/pull/62))

  <details><summary>Details</summary>

  The lockout backoff now rises one step per lock, not one step per request that crosses the limit. A large parallel burst could cross the account-wide limit several times before the lock was visible, and each crossing raised the tier, so the next lock jumped straight to the cap. Only the request whose increment creates the lock now raises the tier and reports `newLock`; a crossing that finds the lock already running (a burst, or a wrong password let through by a device cookie) still counts, but leaves the tier and the lock's end alone and sends no second lock notice. No more guesses get through than before. The same holds for the second-factor lock.

  Signing out every other device (`auth.sessions.revokeOthers`) now checks fresh authentication on the session it reads live from the store, not on the object the caller passed in.

  </details>

### Docs

- Adds attack test A077 for the captcha verifier and points the attack index at the new Learn pages. Tests and docs only; nothing is released. ([#72](https://github.com/noctcore/auth/pull/72))

## 0.2.0 to 0.4.0

0.2.0 was the first release: `@noctcore/auth`, the framework-free core (sessions, sign-up, sign-in, email verification, password reset and change, throttling and lockout, CSRF checks, the store, mail and audit contracts), with `@noctcore/auth-redis` and `@noctcore/auth-prisma`.

0.3.0 added the NestJS module `@noctcore/auth-nestjs` and the tRPC adapter `@noctcore/auth-trpc`, and no flow awaits mail delivery any more.

0.4.0 added the two-factor plugin `@noctcore/auth/two-factor` (TOTP with replay protection, recovery codes, trusted devices, step-up and enforcement) with its stores in `@noctcore/auth-redis` and `@noctcore/auth-prisma`.

The per-package GitHub releases of these versions have the full notes.
