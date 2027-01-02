# @noctcore/auth-trpc

## 0.20.0

Release notes for every `@noctcore/auth*` package in 0.20.0, with the full text of each entry: [v0.20.0](https://github.com/noctcore/auth/releases/tag/v0.20.0).

### Minor Changes

- `auth.oauth.refreshProviderTokens` refreshes a linked provider's tokens one call at a time per account, and stores a rotated refresh token before it answers. ([#588](https://github.com/noctcore/auth/pull/588), [docs](https://noctcore.github.io/auth/build/oidc/#refreshing-provider-tokens))

  **Behaviour change:** an empty refresh token is read as none, whether a provider sends it now or an earlier version kept it, so `providerTokens` answers `refreshToken: null` for it instead of an empty string.

  **Action needed:** a `switch` or a map over `AuthErrorCode` that checks it is exhaustive (a `ResultMessages` map too) must handle the new code `oauth_reconnect_required`.

- `auth.accounts.requireAction` makes a user finish an action before the app opens for them (a forced password change, a verified address, your terms), confining their sessions instead of ending them. ([#594](https://github.com/noctcore/auth/pull/594), [docs](https://noctcore.github.io/auth/build/required-actions/))

  **Behaviour change:** nothing changes for an app whose user store keeps no pending actions, except that a `sessionStanding` hook may now return only `twoFactor` (validation sets `pendingActions` itself, from the store, last), and the messages bundle grew from 16379 to 16904 bytes minified (its budget is raised from 16384 to 17408 bytes). With the actions mapped, a session whose account owes one is refused with `action_required` by every adapter route that needs a session and is not marked for it, and by every flow that acts for the user, the invitations and membership plugins included (they answered `session_expired` for every refusal of their session check and now pass `action_required` on). A public route not marked for it (a Nest `@Public()` route, a tRPC public procedure, a Next.js `session: 'optional'` entry) is not refused, since it answers visitors too, but it gets no session there: this is a choice of the adapters, the same in all three, so a page that renders for visitors still renders, and its handler is never handed the confined session. A tRPC procedure with no access rule (a bare `t.procedure`, or one built only on `csrf`) is none of these and still sees the raw `ctx.auth.session`; `assertProceduresGuarded` refuses such a procedure. `IssuedSession` gains `pendingActions`, so code that builds one by hand must add it.

  **Action needed:** a `switch` or a map over `AuthErrorCode` that checks it is exhaustive (a `ResultMessages` map too), or over the Next.js adapter's `RefusalCode`, must handle the new codes `action_required` and `password_unchanged`. To keep the actions, add a nullable text column to your user table and name it: `fields.pendingActions` (`pendingActions String?`) on Prisma, `columns.pendingActions` with `authPendingActionsColumns()` on Drizzle. Existing rows read as no action.

### Patch Changes

- Every published `@noctcore/auth*` package now ships its `LICENSE` file, and `@noctcore/auth` ships the notices of the code it bundles. ([#581](https://github.com/noctcore/auth/pull/581))

## 0.19.0

Release notes for every `@noctcore/auth*` package in 0.19.0, with the full text of each entry: [v0.19.0](https://github.com/noctcore/auth/releases/tag/v0.19.0).

### Minor Changes

- `checkProduction` reports the "Going to production" items the code can see, `assertProductionReady` refuses an unsafe production start, and the kits run it on boot. ([#563](https://github.com/noctcore/auth/pull/563), [docs](https://noctcore.github.io/auth/start/going-to-production/#check-it-at-startup))

  **Behaviour change:** when `NODE_ENV` is `production`, the NestJS module, the Next.js adapter and the tRPC adapter now run the check at boot and log each finding through the auth's `logger` (`Production check <id>: ...`); the default logger drops them, so pass a `logger` to see them. Nothing is refused unless you set `productionCheck: true` or `{ accept: [...] }`; `productionCheck: false` turns it off.

- `auth.resendEmailVerification` mails a new verification code or link to an address with no session, after sign-up or from a link that expired, with the same answer for every address. ([#571](https://github.com/noctcore/auth/pull/571), [docs](https://noctcore.github.io/auth/learn/email-verification/))

  **Behaviour change:** an error thrown by your `urls.verifyEmail` is replaced by `Error('urls.verifyEmail threw; no verification mail was sent')` and logged by class only, at sign-up and for `requestEmailVerification` too, so it cannot carry the token into your logs.

## 0.18.0

Release notes for every `@noctcore/auth*` package in 0.18.0, with the full text of each entry: [v0.18.0](https://github.com/noctcore/auth/releases/tag/v0.18.0).

### Minor Changes

- New `safeReturnTo` and `returnToCheck` check a `returnTo` or `next` parameter against open redirects, with `@ReturnTo` for NestJS and `returnToInput` for tRPC. ([#540](https://github.com/noctcore/auth/pull/540), [docs](https://noctcore.github.io/auth/learn/open-redirects/))

  **Behaviour change:** the OAuth plugin's `returnTo` now goes through the same check, so a return path with an encoded slash, backslash, percent sign or control character in its path (`/app/%2Fx`), a path that does not decode cleanly (a `%` without two hex digits after it, an overlong sequence such as `%c0%af`), a C1 control character or a trailing space becomes the fallback, and a `returnTo.allowed` entry or `fallback` of that shape is refused at startup.

- `auth.accounts.disable`, `enable` and `status` close an account for now and open it again, ending every session, link, code, key and trusted device it holds. ([#544](https://github.com/noctcore/auth/pull/544), [docs](https://noctcore.github.io/auth/build/closing-accounts/))

  **Behaviour change:** `MemoryUserStore` from `@noctcore/auth/testing` now has the disabled state, so with it every sign-in and every validated request makes one more user store read, and a test that counts store calls sees `findDisabled`. `createAuth` refuses a user store that has some but not all of `findDisabled`, `disableAccount` and `enableAccount`, and an `accounts.revealDisabled` that is not `true` or `false`, or is `true` without the disabled state. The invitations plugin's `create`, `list` and `revoke` and `twoFactor.stepUp` now read the session live: a revoked, expired or idle session gets `session_expired` (reason `session_not_live` for invitations, `session_not_active` for `stepUp`) where it used to act.

  **Action needed:** `AuthErrorCode` has a new code, `account_disabled`. A map with an entry for every code (a `Record<AuthErrorCode, string>` of messages or statuses) needs one for it to typecheck.

## 0.17.0

Release notes for every `@noctcore/auth*` package in 0.17.0, with the full text of each entry: [v0.17.0](https://github.com/noctcore/auth/releases/tag/v0.17.0).

### Minor Changes

- `ctx.auth.setSession` now takes an optional `{ trustedDevice }` second argument to write the two-factor plugin's remembered-device cookie alongside the session, device and CSRF cookies. ([#520](https://github.com/noctcore/auth/pull/520), [docs](https://noctcore.github.io/auth/build/trpc/#two-factor-sign-in-and-remembered-devices))

## 0.16.1

No changes of its own: every `@noctcore/auth*` package is released together. See the [0.16.1 release notes](https://github.com/noctcore/auth/releases/tag/v0.16.1).

## 0.16.0

Release notes for every `@noctcore/auth*` package in 0.16.0, with the full text of each entry: [v0.16.0](https://github.com/noctcore/auth/releases/tag/v0.16.0).

### Minor Changes

- Add the `email_unverified` public code for OAuth linking from an unverified account, and export `OAuthFlows` and `oauthFlows(auth)` from `@noctcore/auth/oauth`. ([#481](https://github.com/noctcore/auth/pull/481), [docs](https://noctcore.github.io/auth/learn/account-linking/))

  **Behaviour change:** `auth.oauth.authorizeLink` and the OAuth link callback now answer `email_unverified` instead of `forbidden` when the signed-in account's own address is not verified.

  **Action needed:** `AuthErrorCode` gains `email_unverified`, so exhaustive `Record<AuthErrorCode, ...>` maps and `never` switches need an entry for it, status maps that fall back for unknown codes should map `email_unverified` like `forbidden` (`403`), and clients matching `forbidden` for this refusal should match `email_unverified`. `auth.oauth` is now typed through `OAuthFlows` with `readonly` members, so code assigning to a property on `auth.oauth` (such as `auth.oauth.callback = ...`) no longer compiles.

## 0.15.2

Release notes for every `@noctcore/auth*` package in 0.15.2, with the full text of each entry: [v0.15.2](https://github.com/noctcore/auth/releases/tag/v0.15.2).

### Patch Changes

- The package READMEs link the NestJS kit at its new path, `examples/nestjs-drizzle`, where `examples/nestjs` no longer exists. ([#455](https://github.com/noctcore/auth/pull/455), [docs](https://noctcore.github.io/auth/build/nestjs/))

## 0.15.1

No changes of its own: every `@noctcore/auth*` package is released together. See the [0.15.1 release notes](https://github.com/noctcore/auth/releases/tag/v0.15.1).

## 0.15.0

Release notes for every `@noctcore/auth*` package in 0.15.0, with the full text of each entry: [v0.15.0](https://github.com/noctcore/auth/releases/tag/v0.15.0).

### Minor Changes

- `email.domainPolicy` denies email domains (or allows only yours) at every door that brings an address in, and `@noctcore/auth/disposable-domains` ships a list of throwaway mail domains. ([#417](https://github.com/noctcore/auth/pull/417), [docs](https://noctcore.github.io/auth/build/email-domains/))

- Responses that set a library cookie or read a session are now `Cache-Control: private, no-store` in every adapter (tRPC fetch: via `authResponseMeta`), and app cache headers cannot weaken it. ([#409](https://github.com/noctcore/auth/pull/409), [docs](https://noctcore.github.io/auth/learn/trust-proxy-and-client-ips/#caches-in-front-of-the-app))

  **Behaviour change:** on NestJS and the tRPC Node adapters, a response to a request that carries a session token, or that the adapter writes a cookie to, is `private, no-store` whatever the route, an interceptor, a middleware or tRPC's `responseMeta` sets; on such a response the response's `setHeader` and `appendHeader` ignore `Cache-Control`, `CDN-Cache-Control` (and every `*-CDN-Cache-Control`), `Surrogate-Control`, `X-Accel-Expires`, `Edge-Control` and `Expires`, and `writeHead` drops them. One directive of the app's `Cache-Control` is kept: a `no-transform` (which Nest's `@Sse()` and tRPC's subscription streams send, so a proxy does not buffer the events) makes the value `private, no-store, no-transform`; no other response gets it. The value the Nest token route and `ctx.auth.csrfToken()` set changes from `no-store` to `private, no-store`. A wrapped Next.js Route Handler and the presence proxy now also drop the CDN cache headers a handler set. `authResponseMeta` drops the app's cache headers on every such response, not only on one that handed out a CSRF token, and drops `Expires` too. A response with no session and no cookie keeps the app's rule, so a first visit (which is handed its pre-session and CSRF cookies) is private, and the next one is not.

  **Action needed:** on the tRPC fetch adapter, pass `responseMeta: authResponseMeta(yours)` (or `authResponseMeta()`) to every handler; tRPC builds that response from the headers as they are, so nothing else keeps the header there.

## 0.14.0

Release notes for every `@noctcore/auth*` package in 0.14.0, with the full text of each entry: [v0.14.0](https://github.com/noctcore/auth/releases/tag/v0.14.0).

### Minor Changes

- Per-IP rate limits now count one canonical address, and group IPv6 by a /64 (`throttle.ipv6Prefix`), so respelling an address or rotating inside one network no longer gives a fresh budget. ([#389](https://github.com/noctcore/auth/pull/389), [docs](https://noctcore.github.io/auth/reference/configuration/#per-ip-keys))

  **Behaviour change:** per-IP counter keys change spelling, so every per-IP counter (the door limits keyed by IP, the lockout's `perAccountIp`, the plugins' per-IP windows and the tRPC adapter's `rateLimited` for an anonymous caller) starts from zero once on upgrade. Account locks, the permanent tier and every per-account, per-user and per-address counter are keyed as before and carry over unchanged. IPv6 callers inside one /64 now share one per-IP budget, the lockout's `perAccountIp` included: a correct password from one address in a /64 clears that budget for every address in it, so another caller in the same /64 guessing at that account gets its `perAccountIp` slots back; the account-wide `perAccount` budget still bounds that guessing.

### Patch Changes

- The package READMEs now describe the OAuth and OIDC, API keys and device-code plugins, every shipped store and the public error codes of the OAuth plugin. ([#346](https://github.com/noctcore/auth/pull/346))

## 0.13.0

Release notes for every `@noctcore/auth*` package in 0.13.0, with the full text of each entry: [v0.13.0](https://github.com/noctcore/auth/releases/tag/v0.13.0).

### Minor Changes

- Sign-in and account linking through identity providers: a new `@noctcore/auth/oauth` plugin with generic OpenID Connect, and a Prisma store for provider accounts. ([#296](https://github.com/noctcore/auth/pull/296), [docs](https://noctcore.github.io/auth/build/oidc/))

  **Behaviour change:** `UserStore.create` may now be called with `passwordHash: null`, for an account made by a provider sign-in. A user store of your own must accept it when you use the OAuth plugin; the Prisma store already does with a nullable column. `AuthMailEvent` gains the `provider-linked` kind, so a mailer with an exhaustive switch over the kinds needs a case for it. `SecretCipher` now receives a `SecretCipherContext`, which carries the provider, the subject and the field when it seals provider tokens. `revokeAllSessions` on the plugin context, and the core flows that call it, can now throw for the reasons `password-reset`, `email-reverted`, `password-change` and `revoke-all`: when a `secureAccount` hook fails, the error is thrown after every session is revoked. Without a `secureAccount` hook (no OAuth plugin), nothing changes. The core's reset, revert, password change and sign-out everywhere still void their tokens when it throws.

  **Action needed:** to use the plugin with Prisma, copy the `AuthProviderAccount` and `AuthProviderAccountOwner` models (including the `issuer` column) from `@noctcore/auth-prisma/prisma/auth.prisma` and migrate. A provider account store of your own must store `issuer` and implement `unlinkAll`. Apps that do not use the plugin need nothing beyond the new mail case. A provider account store of your own also takes `subject` on `unlink`, and removes nothing when the account is another subject's. A flow or plugin of yours that calls `revokeAllSessions` with one of those four reasons puts every step after it (voiding tokens, an audit row, a mail) in `finally`, so a failing `secureAccount` hook cannot skip a step that keeps an intruder out. An app with an HTTP route around sign-out everywhere, reset, revert or password change handles the thrown error like any store failure.

- A sign-out whose session delete fails now fences the session with an epoch bump, and the adapters clear the cookies even when `logout` throws. ([#319](https://github.com/noctcore/auth/pull/319), [docs](https://noctcore.github.io/auth/learn/sessions-and-expiry/#signing-out-fails-closed))

  **Behaviour change:** when the session store cannot delete a live session on `logout`, the user's revocation epoch is bumped instead. That signs out every session of the user, not only the current one, and like any epoch bump it also voids the two-factor trusted devices, the lockout device tokens and any two-factor challenge in flight, so the user passes the second factor again on every device (the trusted-device rows are kept, as on a plain sign-out, but no longer match the epoch). The `logout` audit event then carries `fenced: true`, a `sessions.revoked` event with reason `logout` follows, and `onSessionsRevoked` lists every session the fence ended. Before, `logout` threw and the session stayed valid. Separately, `SessionCookies.signOut` (NestJS), `ctx.auth.signOut` (tRPC) and `signOut` (Next.js) now write the blank session cookie and a fresh pre-session with its CSRF cookie even when `auth.logout` throws, then rethrow. The Next.js `action()` and `route()` wrappers answer that error with `internal` (a 500 from a route), carrying the cleared cookies.

  **Action needed:** the plugin `SessionAccess` type gains a required `endToken`; a hand-built `SessionAccess` (a test mock, say) must add it, for example delegating to `revokeToken`.

## 0.12.0

### Minor Changes

- [#251](https://github.com/noctcore/auth/pull/251) [`fc42147`](https://github.com/noctcore/auth/commit/fc42147dac2d5f1c89072571da1c0a9bb9d2c91e) Thanks [@Shironex](https://github.com/Shironex)! - New `createAuthContext(...).ws(opts)` for tRPC's WebSocket adapter (`applyWSSHandler`, `getWSConnectionHandler`). The upgrade must pass the same `Origin` allowlist and `Sec-Fetch-Site` checks as an HTTP mutation (`csrf.allowedOrigins`, `csrf.crossSiteOrigins`, `csrf.allowSameSite`), or the whole connection is refused with `forbidden` before anything reads the session: a WebSocket has no CORS, so a page on another origin could otherwise read every answer (cross-site WebSocket hijacking). A missing `Origin` is refused unless the new `webSocket: { allowMissingOrigin: true }` option is set, and `Origin: null` is always refused. A request that is not a WebSocket upgrade is refused with an `AuthConfigError`. No cookie is handed out on a socket: `ctx.auth.csrfToken()` and `writesCookies` procedures refuse with an `AuthConfigError` saying why. Every adapter middleware that reads the session validates the upgrade's session token again on each call, touching by the `touch` rule, and hands the procedure the session and user as they are now, so a sign-out, a password change or a revocation refuses the next call on an open socket with `session_expired` while the socket stays open; a running subscription ends at its next event check. `node(opts)` still refuses the socket, now pointing at `ws`. New exported types: `WebSocketOptions`, `WsContextInput`.

### Patch Changes

- Updated dependencies [[`89fa128`](https://github.com/noctcore/auth/commit/89fa128f0df046574c639a2d70a9abcb0433b86d), [`3a1df44`](https://github.com/noctcore/auth/commit/3a1df44fd412e7a11d394e4f5093308b09757edd)]:
  - @noctcore/auth@0.12.0

## 0.11.0

### Patch Changes

- Updated dependencies [[`d847834`](https://github.com/noctcore/auth/commit/d8478349eb22c328c5598aa97c062e82b4277c9a)]:
  - @noctcore/auth@0.11.0

## 0.10.0

### Minor Changes

- [#211](https://github.com/noctcore/auth/pull/211) [`64c6862`](https://github.com/noctcore/auth/commit/64c6862747a6802f510c647f3065c9293d0a3414) Thanks [@Shironex](https://github.com/Shironex)! - Four changes to password reset, for apps that run the whole reset flow on the package.
  
  **Fix: no reset link outlives a failed password write.** `resetPassword` and `changePassword` used to write the new hash first and void the reset links, codes and tickets after it, so a crash, a store error or a refused write left a code-mode ticket, or a link requested meanwhile, that could still set the password. They now void every reset token (and an email change started under the old password) before the write, and once more right after it, before the sessions end, so a link minted while the write ran dies even when ending the sessions throws. A failed or refused write leaves the old password and no link: the user asks again. The sweep after the write is tried twice. Whatever it does, every session is then ended, since the revocation is what signs an intruder out. If the sweep failed twice or the sessions could not be ended, the flow still writes `password.reset` (or `password.changed`) and sends the "password changed" mail for the write that happened, then throws the first failure; after a sweep that failed twice, a link minted during the write may stay live until it expires.
  
  **Behaviour change.** Once the hash is written, a failure to lift the lockout or to mark the address verified no longer throws: it is logged as `Step after a password write failed` (with the step and the user id) and `resetPassword` answers ok. The lock stays until it ends or an admin clears it, and the address stays unverified. `changePassword` now voids a pending email change (and every reset token) before it writes, so a change whose write then fails or is refused has still cancelled the pending email change.
  
  **New: `auth.inspectPasswordReset({ token, meta })`** checks a reset link (the ticket in code mode) without spending it and without mailing anything, for a reset page on load. A live link answers `ok({ userId, email, expiresAt, secondFactorRequired })`: only the account's id and address, since anyone holding the link sees the answer. An unknown, expired or spent one answers `invalid_token`, whichever it is. It counts on the `password-reset` door with `resetPassword`, so a page that checks its link and then resets spends two hits of that door (10 a minute per IP by default); raise `throttle.doors['password-reset']` if your page does both. It writes `password.reset_inspected` or `password.reset_inspect_failed` (no user id for an unknown token). `secondFactorRequired` comes from the new `passwordResetRequirements` hook (`({ user }) => ({ secondFactor?: boolean })`, any `true` wins), which the two-factor plugin answers for a confirmed factor; an app that demands its own factor in `beforePasswordReset` answers it there. The hook may also return a `refuse(...)`, which the check answers, so an account your app always refuses at reset looks the same on the page; an account in an email revert lockout answers `invalid_token`, as its reset does. `@noctcore/auth-trpc` adds `inspectPasswordResetInput` and `resetInspectionOutput`.
  
  **Type change in `@noctcore/auth/testing`:** the valid branch of `TokenRedemption` (from `OneTimeTokens.redeemLink`, `redeemCode` and `peekLink`) now has a required `expiresAt`. Code that builds a valid `TokenRedemption` by hand, a fake token service in your tests say, must add it.
  
  **New audit event `password.reset_issued`** (`userId`, `data.kind` `link` or `code`, the request's IP and user agent) when a reset job stores a link or code, before its mail is handed over, also when the job runs on your queue. Nothing is written for a request that sends nothing; those keep writing `password.reset_request_ignored`.
  
  **New: account mails say where the request came from.** Mail events sent to the address an account already holds carry an optional `meta: { ip, userAgent? }` (type `MailRequestMeta`): `password-reset`, `password-reset-code`, `password-changed`, `lockout`, `account-exists` (where it is the sign-up attempt's IP, so the holder sees where it came from), `email-changed`, `email-change-reverted` and the two-factor plugin's mails. `PasswordResetJob` gains an optional `userAgent`, captured at the request, so the reset mail and the job's audit rows carry the request's IP and user agent when the job runs on a queue worker. Mails to an address the request names itself (`verify-email` after a sign-up, `email-change-confirm` to the new address) and mails to someone other than the account (`email-change-in-use`, `invitation`) never carry it, since nobody has proven that address belongs to the account. A mailer that ignores `meta` keeps working; if your queue stores the whole event, it now stores the IP and user agent too. Jobs queued before this release have no `userAgent` and run as before.

### Patch Changes

- Updated dependencies [[`0d71b22`](https://github.com/noctcore/auth/commit/0d71b22555244e1ea6338d600136cf49670daf4e), [`f82bf2d`](https://github.com/noctcore/auth/commit/f82bf2d61827d0616642aa73b8d8c4bf6a4c0178), [`64c6862`](https://github.com/noctcore/auth/commit/64c6862747a6802f510c647f3065c9293d0a3414), [`69fcecb`](https://github.com/noctcore/auth/commit/69fcecbe0bb04ff5942b1b63e0bd5e0b9181efb8), [`3f39f17`](https://github.com/noctcore/auth/commit/3f39f176891f4d061e09b401a5beace4297230e7), [`3978bf3`](https://github.com/noctcore/auth/commit/3978bf3469a6e0a025d1142a60378a98a2253c87), [`a37f5b2`](https://github.com/noctcore/auth/commit/a37f5b286d3c32196364f04be61514ec4e1afdcd), [`167d3b9`](https://github.com/noctcore/auth/commit/167d3b95af7309202a6ee3a686f52856ae2b96ab), [`7d65a69`](https://github.com/noctcore/auth/commit/7d65a69903b38638a6640b7b89b32f65495edde3)]:
  - @noctcore/auth@0.10.0

## 0.9.0

### Patch Changes

- Updated dependencies [[`ad9f1eb`](https://github.com/noctcore/auth/commit/ad9f1ebbb190fe3908a8280f7808e9685e9601e3), [`d83c560`](https://github.com/noctcore/auth/commit/d83c5608d7368596f602c1b86bf61a7ef6376181)]:
  - @noctcore/auth@0.9.0

## 0.8.0

### Minor Changes

- [#190](https://github.com/noctcore/auth/pull/190) [`72a2d67`](https://github.com/noctcore/auth/commit/72a2d671ebb6e0b9a75b6c64280a050de377393a) Thanks [@Shironex](https://github.com/Shironex)! - The CSRF options are now checked for their type at startup, in `resolveCsrfSettings` and so in both adapters (`AuthModule.forRoot` and `createAuthContext`), with an `AuthConfigError` naming the option. `csrf.allowSameSite` must be `true` or `false` (or left out): it was read by truthiness, so the string `"false"` from the environment turned the weaker same-site mode on. `csrf.secrets` must be a list of strings or bytes, `csrf.allowedOrigins` and `csrf.crossSiteOrigins` lists of strings, and `csrf.headerName` a string. In the NestJS adapter, `csrf.exempt` must be a list of paths and RegExps.
  
  **Behaviour change:** a configuration that started before can now refuse to start. `allowSameSite` given as a string or a number (it ran in same-site mode for any truthy value, `"false"` included), `allowedOrigins` given as one string (it was read character by character, so every unsafe request was refused), and an `exempt` given as one string (read character by character, it exempted the path `/` from CSRF), or holding an entry that is neither a string nor a RegExp (the first unsafe request then threw), are refused at boot. Pass real booleans and lists, for example `allowSameSite: process.env.CSRF_ALLOW_SAME_SITE === 'true'`.

- [#189](https://github.com/noctcore/auth/pull/189) [`3f1c849`](https://github.com/noctcore/auth/commit/3f1c849e570ec2dda7eecbea01aff45c273621f6) Thanks [@Shironex](https://github.com/Shironex)! - During a CSRF secret rollover (`csrf.secrets: [NEW, OLD]`) a safe request now replaces a token signed by the previous secret with one under the current secret, in `handOutCsrfToken` and so in both adapters. Before, any token that verified under any listed secret was kept, so no client moved to the new secret while the old one was listed: removing the old secret answered every client's next unsafe request with a 403, and a leaked old secret could not be retired early. The old secret can go once clients have made a safe request since the rollover; the NestJS guide and the CSRF learn page say so. The unsafe-request check is unchanged: the header must equal the cookie.
  
  **Behaviour change:** during a rotation, a page that kept the old token in memory (a single page app or desktop shell that read `csrfToken()` once, or a second tab) gets one 403 after another request reissued the cookie, because its header no longer equals the cookie. It should read the token again from the cookie or the token route, or retry once after a safe request. Before, such a page kept working until the old secret was removed, and then failed the same way.

- [#191](https://github.com/noctcore/auth/pull/191) [`4672099`](https://github.com/noctcore/auth/commit/467209930f7a22907a370689027501bad3bdf5ae) Thanks [@Shironex](https://github.com/Shironex)! - `assertNoSecretQueries` catches more secret names in a query's input, and splits a key into words in linear time.
  
  New names: run-together forms behind a lead the camelCase form already flagged (`pincode`, `newpin`, `oldpin`, `currentpin`, `twofactorcode`, `2facode`, `hotpcode`), `hotp` and `pwd` as words, `credential`, `jwt`, `bearer` and `authorization` as the last word of a key (`credentials`, `accessJwt`; `credentialId`, `jwtIssuer` and `authorizationUrl` still pass), and the key pairs `privateKey`, `accessKey`, `signingKey` and `encryptionKey` beside `apiKey`, written as two words or one (`apikeys` used to slip through). `publicKey`, `keyboard`, `sessionId`, `pass` and `signature` still pass: the first two are no secret, and the last three are as often a plain identifier, a flag or a value meant for a URL.
  
  The word split used a regular expression that backtracked over every run of capitals, about 5 s on a 100,000 character all-caps key. It is now one pass over the key and gives the same words on every input.
  
  Behaviour change: a router whose queries take one of these names in their input now fails `assertNoSecretQueries` where it used to pass. That includes a postal `pincode` field and an `accessKeyId`. Make the procedure a mutation, or list its path in `allow` once checked by hand.

- [#171](https://github.com/noctcore/auth/pull/171) [`9247251`](https://github.com/noctcore/auth/commit/92472510f02542e763fdd7b2e8ee41061520a15f) Thanks [@Shironex](https://github.com/Shironex)! - `assertNoSecretQueries` now catches plural and run-together secret names in a query's input: `recoveryCodes`, `backupCodes`, `passwords`, `apiTokens`, `accessTokens`, `resettoken`, `otpcode`, `verificationcode` and `apiKey` (and its plural). It used to match whole words only, so a secret named that way travelled in the request URL without failing the check. A key is split into words (camelCase, snake_case, kebab-case), and a word matches when it is a secret word, its plural, or ends in a long secret word (`token`, `password`, `secret`); `code`, `pin` and `otp` match alone or behind a known lead such as `otp`, `verification` or `reset`. Names such as `postcode`, `barcode`, `pinned` and `spinner` still pass.
  
  Behaviour change: a router whose queries take one of these names in their input now fails `assertNoSecretQueries` where it used to pass. Make the procedure a mutation, or list its path in `allow` once checked by hand.

- [#193](https://github.com/noctcore/auth/pull/193) [`7f7f3a3`](https://github.com/noctcore/auth/commit/7f7f3a39282668a11a5b6bd28b96ed1abaa2025e) Thanks [@Shironex](https://github.com/Shironex)! - The startup option checks are finished: the value options listed below, which were read without a type check, now refuse a value of the wrong type when `createAuth`, a plugin, a factory (`argon2id`, `turnstile`, `pwnedPasswords`) or an adapter starts, with an `AuthConfigError` that names the option, instead of a raw `TypeError` at startup or a crash on the first request that reads it.
  
  The ports (`logger`, `clock`, `metrics`, and the `logger` of `turnstile` and `pwnedPasswords`) are not checked.
  
  - `throttle: { lockout: null }` boots with the defaults, like a missing `lockout` (it threw a `TypeError`).
  - A duration that does not parse (`'15 min'`, `NaN`, a negative number) throws an `AuthConfigError` naming the key instead of a `TypeError` from the parser: the flow `ttl`s, `passwordReset.ticketTtl`, `emailChange.revertTtl` and `blockAfterRevert`, the `session` durations, the `throttle.lockout` durations and rule windows, `background.timeout`, and the plugins' durations and rule windows.
  - A missing `csrf`, `csrf.secrets` or `csrf.allowedOrigins` in either adapter throws an `AuthConfigError` naming it instead of a `TypeError`.
  - A `session.idleTimeout: null` now gives the default on every sign-in; it passed the startup check and then threw on each sign-in.
  - A `null` `twoFactor` `required`, `enforcement` or `importedRecoveryCodes`, a `null` `previousSecret`, `background`, `background.maxPending`, `clientIpHeader` and `argon2id(null)` or `pwnedPasswords(null)` count as left out.
  
  **Behaviour change:** a configuration that started before can now refuse to start. Each value refused was already broken (it crashed on first use, turned a check off, or quietly meant something else), but a deployment that passes one stops booting until it is fixed. Now refused:
  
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

- [#192](https://github.com/noctcore/auth/pull/192) [`4f513b1`](https://github.com/noctcore/auth/commit/4f513b192be00bc52cf014c55a5794f24c3485f8) Thanks [@Shironex](https://github.com/Shironex)! - Every session check (`authed`, `freshAuth`, `role`, `protectedProcedure`, and the nestjs-trpc `AuthGuardMiddleware`, `AuthedMiddleware`, `FreshAuthMiddleware` and `RoleMiddleware`) now keeps a subscription's events behind it. tRPC builds the context once per HTTP request and an SSE subscription (`httpSubscriptionLink`) is one request that stays open, so a stream opened before a sign-out, a password change or a revocation kept sending events to that browser until the client left or `sse.maxDurationMs` ended it. Now, before an event leaves, when the last check that saw the session live started longer ago than the new `revalidateSubscriptions` option of `createAuthContext` (default `'30s'`, a number in seconds, `0` for every event, `false` to turn it off), the session is validated again without counting as activity and its user loaded, and a refusal ends the stream with `session_expired` (or `two_factor_enrollment_required`) in place of the event. A stream that sends nothing reads nothing. A store failure ends the stream with `internal`, which the client retries by reconnecting. The bound is read on the core's clock, which is not monotonic: a backwards step delays the next check. A procedure that returns an observable is read as an async iterable, as tRPC's SSE handler reads it.
  
  Behaviour change: an open subscription behind a session check used to keep sending events after its session was revoked, expired or its user deleted; it now ends with `session_expired` at the first event after the bound. The check does not count as activity, on purpose: a page that only reads an SSE stream sends no activity, so the stream ends with `session_expired` once `idleTimeout` passes and the user is signed out. A bad `revalidateSubscriptions` value stops the boot with an `AuthConfigError`. Pass `revalidateSubscriptions: false` to keep the old behaviour.

- [#170](https://github.com/noctcore/auth/pull/170) [`a2f297a`](https://github.com/noctcore/auth/commit/a2f297a6526cc2afee641051678bf5a4b1ba2e82) Thanks [@Shironex](https://github.com/Shironex)! - `writesCookies`, and `WritesCookiesMiddleware` on nestjs-trpc, now refuse a query, as they already refused a subscription and a streamed batch. A query skips the CSRF check and runs on a GET, which a link on another site can send with the `SameSite=Lax` session cookie, so a cookie-writing query let that site sign the user out or make any other session write the query did. They also run the CSRF check on the mutation themselves, so a cookie writer built on a bare `t.procedure` (no `publicProcedure` or session check in front) is refused when forged instead of running. `assertProceduresGuarded` now also names a query or subscription marked `writesCookies`.
  
  `ProcedureAccess`, the item type `describeProcedures` returns, gains a required `writesCookies: boolean` field. Code that builds `ProcedureAccess` literals, or deep-equals the output of `describeProcedures`, needs the new field.
  
  Behaviour change: a procedure that is not a mutation and carries `writesCookies` used to run; it is now refused on every call with an `AuthConfigError` before it runs (the client sees `internal`), and `assertProceduresGuarded` fails on it. Make it a mutation. A mutation marked `writesCookies` without any other CSRF check in its chain used to run on a forged request; it is now refused with `forbidden` (403). A request from your own page with the CSRF token passes as before.

### Patch Changes

- [#183](https://github.com/noctcore/auth/pull/183) [`267a758`](https://github.com/noctcore/auth/commit/267a7589753a4503c2e158c57223e4874babda72) Thanks [@Shironex](https://github.com/Shironex)! - The NestJS and tRPC adapters now run one CSRF implementation, in the core, instead of a copy each: the option checks (`resolveCsrfSettings`), the cookie reading (`readCsrfCookies`), the verdict on an unsafe request (`csrfRequestAllowed`), the token a safe request hands out (`handOutCsrfToken`), the cookies written with a new or ended session (`bindCsrfToSession`, `startCsrfPreSession`) and the Node `Set-Cookie` appender (`appendSetCookie`). The core also exports the `isSafeMethod` its CSRF checks already used. An app that mounts both adapters gets the same answer from each for the same cookies, and a change to the rules lands once. The adapters answer every request exactly as before: same checks, same cookies and attributes, same error codes.
  
  New exports for adapter authors in `@noctcore/auth`: `resolveCsrfSettings`, `readCsrfCookies`, `csrfRequestAllowed`, `handOutCsrfToken`, `bindCsrfToSession`, `startCsrfPreSession`, `appendSetCookie` and `isSafeMethod`, with the types `CsrfSettings`, `CsrfSettingsInput`, `CsrfContext`, `CsrfCookies`, `CsrfSessionRef`, `CsrfHandout` and `SetCookieTarget`.

- [#141](https://github.com/noctcore/auth/pull/141) [`d029254`](https://github.com/noctcore/auth/commit/d02925466121fa36f5e999d01528f3fcba4575f8) Thanks [@Shironex](https://github.com/Shironex)! - The nestjs-trpc middleware classes (`AuthGuardMiddleware`, `CsrfMiddleware`, `AuthedMiddleware`, `WritesCookiesMiddleware`, and the classes `RoleMiddleware`, `FreshAuthMiddleware` and `RateLimitMiddleware` make) now fit nestjs-trpc's `TRPCMiddleware` type under `strict`, so they go in `globalMiddlewares` and `@UseMiddlewares` without a cast. Their `use` now takes `NestTrpcMiddlewareOptions`, exported by name, whose `next` takes an optional `ctx` typed as nestjs-trpc types it. Runtime behaviour is unchanged, and the package still needs no nestjs-trpc types.

- [#161](https://github.com/noctcore/auth/pull/161) [`8cbf35f`](https://github.com/noctcore/auth/commit/8cbf35fa0c7edd5094652d150fe9488e21e1b3bf) Thanks [@Shironex](https://github.com/Shironex)! - `createAuthContext(...).node` now refuses tRPC's WebSocket adapter (`applyWSSHandler`) with an `AuthConfigError` naming the reason, before it reads a cookie or validates a session. The adapter passes its socket as `res` and builds the context once per connection, so a first visit failed with `internal` and a signed-in connection kept answering as the user after a sign-out, a password change or a revocation. WebSocket is not supported yet. The check refuses any response that cannot set headers, so tRPC's Fastify adapter (whose reply has no `setHeader`) is refused too: Fastify is not supported yet, as on the Nest adapter. The fetch adapter and the standalone, Express and nestjs-trpc (Express) adapters are unchanged.
- Updated dependencies [[`c35f32e`](https://github.com/noctcore/auth/commit/c35f32e476dd9c01ef54486247ec85c73449ad64), [`c3ef03e`](https://github.com/noctcore/auth/commit/c3ef03e924fdc9ef106868ddd6b0ccebbf49bfe2), [`316c490`](https://github.com/noctcore/auth/commit/316c4903959ebeab9bbea5cfc59254a7801134c2), [`72a2d67`](https://github.com/noctcore/auth/commit/72a2d671ebb6e0b9a75b6c64280a050de377393a), [`3f1c849`](https://github.com/noctcore/auth/commit/3f1c849e570ec2dda7eecbea01aff45c273621f6), [`e7bf0be`](https://github.com/noctcore/auth/commit/e7bf0be9b8f0e1a253edc55077ddc58e233907ed), [`c1569e0`](https://github.com/noctcore/auth/commit/c1569e08b125114b81c4501360badf63ab38892e), [`8b8c847`](https://github.com/noctcore/auth/commit/8b8c8470097a1b5fe7de86d47952f78f790439fe), [`a1cb334`](https://github.com/noctcore/auth/commit/a1cb3349b4216448195f734c51c91793a7200579), [`267a758`](https://github.com/noctcore/auth/commit/267a7589753a4503c2e158c57223e4874babda72), [`3c61c82`](https://github.com/noctcore/auth/commit/3c61c822485da0e16785498bfe4694eabec3565c), [`10baeb2`](https://github.com/noctcore/auth/commit/10baeb28d39b11343d229c2db371f5df32513791), [`4e16b32`](https://github.com/noctcore/auth/commit/4e16b32fe7343be2a7e31c2c870519c29dab79e5), [`78f6e4f`](https://github.com/noctcore/auth/commit/78f6e4f3473689594bd464839c996e4d06afcf75), [`7f7f3a3`](https://github.com/noctcore/auth/commit/7f7f3a39282668a11a5b6bd28b96ed1abaa2025e), [`b907ce5`](https://github.com/noctcore/auth/commit/b907ce5713b7434cba547b9ff004fd174756d324)]:
  - @noctcore/auth@0.8.0

## 0.7.0

### Minor Changes

- [#134](https://github.com/noctcore/auth/pull/134) [`eb87941`](https://github.com/noctcore/auth/commit/eb8794111d0d893fa4473aa0703a978b4af15059) Thanks [@Shironex](https://github.com/Shironex)! - Both adapters can now validate a request without counting it as activity, so a page that polls on a timer no longer keeps an idle session alive for its whole absolute lifetime. The default is unchanged: every request touches.
  
  - NestJS: a new `touch` option on `AuthModule`, `true`, `false` or a predicate `(request) => boolean` over the request's method, path (a global prefix included, no query string) and headers. It runs before the one validation of the request. A request it marks passive is answered with its session and leaves `lastActiveAt` alone. New exported type `TouchRequest`.
  - tRPC: a new `touch` option on `createAuthContext`, `true`, `false` or a predicate `(path) => boolean` asked about each procedure path of the request, and a procedure meta `touch: false` (on `AuthProcedureMeta`). Both are read from the calls tRPC parsed before it built the context. A batch touches when any of its procedures is active, and a request whose adapter names no calls touches as before.
  - The CSRF checks and the guards' decisions do not change with the option, and the session is still validated once per request.

- [#135](https://github.com/noctcore/auth/pull/135) [`f4f0852`](https://github.com/noctcore/auth/commit/f4f085256879f203a3ebb998695de571d7cf57ab) Thanks [@Shironex](https://github.com/Shironex)! - Both adapters now hand the CSRF token to a client that cannot read the API's cookies, such as a desktop shell on its own scheme or a web app on another origin than the API. Until now such a client had no token for its first sign-in, nor for any unsafe request after a restart with a persistent session.
  
  - NestJS: `SessionCookies.csrfToken(request, response)` returns `{ csrfToken }` for a `@Public()` GET route (for example `GET /csrf-token`). It is exactly the token `CsrfMiddleware` set or kept as the `csrf` cookie on that response, minting the pre-session and the cookie when missing, and it marks the response `Cache-Control: no-store`. It throws an `AuthConfigError` on an exempt path (which still mints nothing) and on an unsafe method.
  - tRPC: `ctx.auth.csrfToken()` returns `{ csrfToken }` in a public query sent with GET, with the same guarantees. It throws an `AuthConfigError` on a request with an unsafe method, on a streamed batch (`httpBatchStreamLink`) and in a subscription.
  - tRPC: `authResponseMeta(responseMeta)` wraps the app's `responseMeta` (or stands alone as `authResponseMeta()`) and keeps `Cache-Control: no-store` on every response that handed out a token, dropping these headers the app returned: `Cache-Control`, `Surrogate-Control`, `CDN-Cache-Control`, every `*-CDN-Cache-Control` (such as `Cloudflare-CDN-Cache-Control`), `X-Accel-Expires` and `Edge-Control`. A proxy-specific cache header outside this list is not touched; keep such rules off the token route. Without it, tRPC lets the headers `responseMeta` returns replace or join the `no-store` the call set, so a caching rule there (such as `s-maxage` on public queries, or a CDN or proxy cache header) could put the token in a shared cache. Pass it to every tRPC handler you create that serves the token query; on nestjs-trpc 2.14.0 and later that is `TRPCModule.forRoot({ trpc: { responseMeta: authResponseMeta(yours) } })`. Before 2.14.0 nestjs-trpc has no `responseMeta`, so nothing inside tRPC can replace the `no-store`: keep cache-setting middleware off the base path, or serve the token from Nest with `SessionCookies.csrfToken`.
  - NestJS: `no-store` does not reach a cache inside the app. Keep the token route out of `CacheInterceptor`, any other response cache, and any interceptor or middleware that sets `Cache-Control` after the handler.
  - The token stays bound to the session or pre-session and the cookie is still required next to it, and an unsafe request from an origin outside the allowlist is refused on its `Origin` and `Sec-Fetch-Site` whatever the token, and whatever the app's CORS lets a page read, so reading it from a response grants nothing a cross-site page could use. Attack tests A100 and A101 pin that.

### Patch Changes

- Updated dependencies [[`1a9c977`](https://github.com/noctcore/auth/commit/1a9c977b4db46fbb4d8be774dffad7f0cdbc7950)]:
  - @noctcore/auth@0.7.0

## 0.6.0

### Minor Changes

- [#93](https://github.com/noctcore/auth/pull/93) [`5ef423f`](https://github.com/noctcore/auth/commit/5ef423f29ac787f97ec06e60e4bbefb672907732) Thanks [@Shironex](https://github.com/Shironex)! - The NestJS and tRPC adapters now work with a desktop shell served from its own scheme (such as `app://desktop`).
  
  - The CSRF cookie (`__Host-csrf`), the pre-session cookie (`__Host-presession`) and the blank cookie that clears a refused session take the session cookie's `SameSite` for the request's `Origin`, instead of a fixed `Lax`. A cookie written next to a new session takes that session cookie's own value. With the default `session.cookie.sameSite` (`'lax'`) nothing changes. An app that sets it to `'strict'`, `'none'` or a function now gets the same answer on these cookies too.
  - New `csrf.crossSiteOrigins` option in both adapters: exact origins whose cross-site requests are accepted. A listed origin passes the `Origin` check, and its `Sec-Fetch-Site: cross-site` requests pass the fetch-metadata check. The double-submit token is still required. Matching is exact (scheme, host and port). At boot, an entry fails if it is a wildcard, `null`, has no host, or carries a path, query, fragment or user info. The list is empty by default, so behaviour is unchanged until you name an origin. Trust a listed origin as much as your own: see the threat model.
  - Core: `resolveSameSite(config, origin)` gives the session cookie's `SameSite` for an origin (used by every cookie that travels with it), `verifyFetchSite` takes optional `origin` and `crossSiteOrigins` inputs, and `assertExactOrigins(origins, option)` checks an origin allowlist at boot. Each adapter also refuses `SameSite=None` when its cookies are not Secure, even if the cookie config claims they are.

- [#98](https://github.com/noctcore/auth/pull/98) [`1ac8ef2`](https://github.com/noctcore/auth/commit/1ac8ef25814bfed484dd94cd45f55ee107407712) Thanks [@Shironex](https://github.com/Shironex)! - Email normalisation is now configurable with `email.normalize`. The default (`'standard'`) is unchanged and stores byte-identical spellings, so existing data keeps matching.
  
  - `'ascii'`: the same spelling as the default, but an address with a non-ASCII character is answered with the new public code `email_not_ascii` (sign-in still answers `invalid_credentials`, with `email_not_ascii` as the audited reason). The tRPC adapter maps it to `BAD_REQUEST`.
  - `'unicode'`: keeps Unicode addresses. NFC, then lowercase of the domain and the local part (the Greek final sigma folded to the plain one in the local part, so case variants of a Greek address stay one account; a domain keeps a typed final sigma, as IDNA2008 does). Refuses invisible, bidi, control, unassigned and compatibility characters, punycode labels, any part that mixes scripts (the Chinese, Japanese and Korean mixes with Latin are allowed), the dotless i, the IPA Extensions block (U+0250 to U+02AF) and a combining dot above on i or j. So a letter from another script, an invisible character, a compatibility form or one of those Latin letters cannot make a lookalike account. There is no UTS 39 confusables check: an address written wholly in another script, or with another same-script lookalike, is accepted as a different account, and the verification mail to that mailbox is the backstop.
  - A function `(email) => string | null`: your own policy. It must be pure, deterministic and idempotent, and return a single plain address (exactly one `@`, non-empty parts, no whitespace, commas, angle brackets or control characters, at most 254 bytes). `createAuth` runs it over a sample at startup and refuses one that throws, returns something unusable, answers differently twice, is not idempotent or merges different mailboxes; on each call an address whose result is unusable or not a fixed point is refused and logged with the error's class name only.
  
  One resolved normaliser now serves every flow (register, login, password reset, email verification, email change, invitations), every stored address and every counter key. It is exposed as `auth.normalizeEmail(email)` for your own code and as `normalizeEmail` and `parseEmail` on the plugin context; the exported `normalizeEmail` stays the `standard` policy. An unknown policy name fails at startup.
  
  Lookups by address are now exact on the core's side for every policy: a user row whose stored email is not exactly the normalised address asked for counts as not found, so a store behind a case- or accent-insensitive collation cannot reach one account under several spellings with separate lockout and rate-limit keys. `userStoreConformance` gains the case "different spellings must not match", and the plugin context gains `findCredentialByEmail`. A binary or accent-sensitive collation on the email column is recommended (see the auth-prisma README).
  
  Changing the policy on a live database needs a data migration first: rows stored under the old policy no longer match. The package does not migrate data; see the configuration reference.
  
  Upgrade note: because lookups are now exact, a row whose email was written outside the flows (an import, an admin tool, a seed) in a spelling the normaliser would not produce is unreachable, even under the default policy: its owner can no longer sign in, reset or be found by address. Before upgrading, find the rows where the stored email differs from `auth.normalizeEmail(email)` (for the default policy, any row with uppercase letters, surrounding whitespace or a non-ASCII character), then rewrite them or merge duplicates.

- [#96](https://github.com/noctcore/auth/pull/96) [`0713d60`](https://github.com/noctcore/auth/commit/0713d60d21052e2d24c9ddd23a59225ec5e5a80e) Thanks [@Shironex](https://github.com/Shironex)! - Add two opt-in lockout options, both off by default, so the default lockout (a capped temporary lock answered like a wrong password) is unchanged.
  
  - `throttle.lockout.permanent: { afterLocks, trustedDevices? }`: after `afterLocks` temporary locks in a row (a successful sign-in or a completed password reset resets the count), the next lock holds until an admin lifts it with the new `auth.lockout.clear({ email | userId, meta })`; `auth.lockout.inspect` reads the state. A password reset does not lift it. The lock is kept under the user id, so it follows the account through an email change; a lock on an address with no account is cleared when someone signs up on it. A permanent lock ends the account's sessions (`onSessionsRevoked` hears `locked-permanently`), writes an `account.locked_permanently` audit row, mails the owner a `lockout` mail with `permanent: true`, and runs the new `onPermanentLock` hook. With `trustedDevices` (the default) the owner's device cookie still gets through and no session may change the email; with `trustedDevices: false` every session and device cookie ends and every session door is refused until the clear, session validation included, so a session the background revocation failed to end is refused on its next request. Trade-off: anyone who knows an address can lock its owner out on purpose, so pair it with a captcha and per-IP rate limits.
  - `throttle.lockout.revealLocked`: login answers the new public code `account_locked` (with `retryAfterSeconds` for a temporary lock) instead of `invalid_credentials` while the address is locked. Trade-off: the answer tells anyone that the address is locked and when it lifts, an enumeration signal the generic answer does not give.
  
  `AuthErrorCode` gains `account_locked`; code that switches exhaustively over it needs a case. `@noctcore/auth-trpc` maps it to `FORBIDDEN`. The counter store conformance suite gains a case for the far-future expiry the permanent tier stores its marker with.

- [#100](https://github.com/noctcore/auth/pull/100) [`5144b55`](https://github.com/noctcore/auth/commit/5144b55b2e39d1dd82a71c3fdbfbaf184be45046) Thanks [@Shironex](https://github.com/Shironex)! - `sessions.list` no longer returns the session's store key. Each entry now carries a public `handle` in place of `id`: an HMAC-SHA-256 of the store key under a key derived from the server secret, as 43 characters of unpadded base64url, so a page that shows the list (or anything that reads it) never learns a store key, and a leaked store cannot be matched against handles without the secret. `sessions.revoke` takes `{ session, handle, meta }` and looks the handle up among the caller's own live sessions only; a handle it does not find (garbage, a raw store key, a gone session or another user's) answers `{ revoked: false }`, always the same. Another device still needs a fresh password proof, asked before any lookup.
  
  `onSessionsRevoked` now also receives `sessionHandles`, the same sessions' handles in the order of `sessionIds`, for every reason (`evicted` included), so apps can match revocations against the list. The new `auth.sessions.handle(sessionId)` (and `sessionHandle` on the plugin context) maps a store key you hold on the server to its handle. Rotating the server secret changes every handle; sessions survive it.
  
  `@noctcore/auth-trpc`: `sessionSummaryOutput` has `handle` in place of `id` and strips a store key a procedure returns, and `revokeSessionInput` is `{ handle }`.
  
  Migration (a breaking change to a public shape): rename `id` to `handle` in your session list and revoke routes and in any client code, and drop session ids a client stored, since revoke no longer accepts a store key: list again and use the handles it returns. See "Session handles" on the Sessions and expiry page.

- [#110](https://github.com/noctcore/auth/pull/110) [`7376b1e`](https://github.com/noctcore/auth/commit/7376b1e0b066238cb930d0ae248c1a08b0f41db3) Thanks [@Shironex](https://github.com/Shironex)! - `rateLimited` in the tRPC adapter can now count per signed-in user, take named tiers and skip exempt procedures. Counting per client IP stays the default.
  
  - A rule with `keyBy: 'user'` counts a signed-in caller by user, across IPs. The user comes only from the session the core accepted; a call with no session or with a refused cookie counts by its client IP. The counter key holds the core's keyed hash of the user id (an HMAC under a key derived from the server secret), never the id or a plain hash of it.
  - `createAuthMiddlewares(t, { rateLimits })` takes named rules, checked at boot. `rateLimited(name, 'tier')` picks one (tier names are typed, an unknown one throws); without a rule, `rateLimited(name)` takes the tier named `name`, then the `default` tier, then 10 a minute as before.
  - A procedure whose meta says `rateLimit: 'exempt'` is never counted, also by a limit on its base procedure. Add `RateLimitMeta` to your meta type. The nestjs-trpc `RateLimitMiddleware` reads the same meta and takes `keyBy`.
  - `TrpcAuth['context']` now needs `keyedHash(purpose, message)`. The object `createAuth` returns has it; a hand-made stand-in must add it.
  - New exported types: `AuthMiddlewareOptions`, `RateLimitKeyBy`, `RateLimitMeta`, `TrpcRateLimitRule`.

- [#94](https://github.com/noctcore/auth/pull/94) [`8ca8e82`](https://github.com/noctcore/auth/commit/8ca8e82e4e136d31ccd46048541921ba567fc7bc) Thanks [@Shironex](https://github.com/Shironex)! - Trust proxies by address, and read the client IP from an edge header through a trusted hop.
  
  - `trustedHops` (in `clientIp` and in both adapters) also takes a list of proxy addresses, CIDR ranges and the Express presets `loopback`, `linklocal` and `uniquelocal`, which expand to the same ranges Express uses. With a list, `X-Forwarded-For` is read only when the socket address is inside it, and the first address outside it, from the right, is the client. `resolveTrustedProxies` checks and expands a list and refuses an unknown name, a malformed range or a range that holds every address (such as `0.0.0.0/0`); on the request path such a list trusts nothing instead of throwing. An IPv6 zone id on the socket address is dropped before matching. `isTrustedAddress`, `resolveTrustedHops`, `resolveClientIpHeader`, `TRUST_PROXY_PRESETS` and the `TrustedHops` type are exported too.
  - New opt-in `clientIpHeader` option in the NestJS and tRPC adapters (and `trustedHeader` in `clientIp`), such as `cf-connecting-ip`. It needs `trustedHops` as a proxy list naming the edge (it is refused at boot with a hop count, which never checks the socket address), and the header wins only when the socket address is inside that list and the value is exactly one valid IP; otherwise the `X-Forwarded-For` rule decides. Off by default, so nothing changes until it is set.
  - `trustedHopsFromEnv` and `configureTrustProxy` accept a `TRUST_PROXY` list such as `loopback, 10.0.0.0/8` and return it with the presets expanded (their return type is now `TrustedHops`, a number or a list); `configureTrustProxy` sets the same list on Express.

### Patch Changes

- [#124](https://github.com/noctcore/auth/pull/124) [`c2a26b4`](https://github.com/noctcore/auth/commit/c2a26b4af8954f9662bf72ed7ffaed15bbad1f53) Thanks [@Shironex](https://github.com/Shironex)! - A request that loses the race to adopt a legacy session (`adoptLegacySessions`) no longer signs the user out. Its refusal now carries the reason `session_adopting` (the new `adopting` session refusal) instead of `session_unknown`, and the new `clearsSessionCookie(result)` is false for it, so the NestJS CSRF middleware and the tRPC context keep the cookie and the next request finds the session the winning request wrote. Both adapters now decide whether to clear the session cookie through `clearsSessionCookie`. While the wrapper is installed, every token neither store knows is refused this way, so its cookie is kept until the user signs in again or the wrapper is removed; a malformed token and an old record the wrapper drops still clear it.

- [#111](https://github.com/noctcore/auth/pull/111) [`324401b`](https://github.com/noctcore/auth/commit/324401b039d245f21b5dd6f9d0595cf4fabecbc6) Thanks [@Shironex](https://github.com/Shironex)! - The two-factor plugin takes an `enforcement` option: a per-user policy, `({ user }) => { required, graceEndsAt? }`, so an app can require a factor of a tenant's existing users with a grace window. It is checked on every validated request, never stored, so a policy change or a closing window applies without a new sign-in. In the window the session carries `twoFactor: { state: 'grace', graceEndsAt }`; after it the user still signs in, but the session is `twoFactor: { state: 'enrollment-only' }` and the adapters let it reach only the routes marked for enrollment. A policy that throws reads as enrollment-only. `auth.twoFactor.sweepUnenrolled({ userIds })` revokes the sessions of users past their window without a factor (reason `two-factor-required`), and `status` reports the standing as `enforcement`. `enforcement` replaces `required`: pass one or the other.
  
  The core adds the `sessionStanding` hook, the `ValidatedSession`, `SessionStanding` and `TwoFactorStanding` types (`validateRequest` now returns a `ValidatedSession`), and the `two_factor_enrollment_required` error code. An app with an exhaustive map over `AuthErrorCode` needs an entry for it.
  
  `@noctcore/auth-nestjs`: `@TwoFactorEnrollment()` marks a route or controller an enrollment-only session may reach; the guard refuses it elsewhere with 403 `two_factor_enrollment_required`. `describeRoutes` reports `twoFactorEnrollment`.
  
  `@noctcore/auth-trpc`: `authed` (and `role`, `freshAuth` and `AuthGuardMiddleware`) refuse an enrollment-only session with `FORBIDDEN` `two_factor_enrollment_required` unless the procedure's meta says `twoFactorEnrollment: true`; the new `AuthProcedureMeta` type names the meta keys the adapter reads.
- Updated dependencies [[`5ef423f`](https://github.com/noctcore/auth/commit/5ef423f29ac787f97ec06e60e4bbefb672907732), [`89932e2`](https://github.com/noctcore/auth/commit/89932e2e1ee9c903e19db79643a58352263124d8), [`a78835e`](https://github.com/noctcore/auth/commit/a78835e018c59fb82863bcea122cf7d6fb4f6c82), [`1ac8ef2`](https://github.com/noctcore/auth/commit/1ac8ef25814bfed484dd94cd45f55ee107407712), [`bb44bef`](https://github.com/noctcore/auth/commit/bb44bef7700c67859180c2ab2290176daecc024a), [`8dd0bda`](https://github.com/noctcore/auth/commit/8dd0bda06892aa9ecab3ec4f69ee5e7158354cc5), [`e30dfba`](https://github.com/noctcore/auth/commit/e30dfbab3fb5af0f344ec3e70619a9517c8b20c6), [`c2a26b4`](https://github.com/noctcore/auth/commit/c2a26b4af8954f9662bf72ed7ffaed15bbad1f53), [`d66c19f`](https://github.com/noctcore/auth/commit/d66c19fd9445ec8879776e569f63f729e1d2d25f), [`0713d60`](https://github.com/noctcore/auth/commit/0713d60d21052e2d24c9ddd23a59225ec5e5a80e), [`67f1b27`](https://github.com/noctcore/auth/commit/67f1b273529f8612b9addd5ad8fa9f9210c75dd0), [`6e59447`](https://github.com/noctcore/auth/commit/6e59447af177ef851779d051b92044d5866e0d2b), [`6220dfe`](https://github.com/noctcore/auth/commit/6220dfe270fc94dd4f42fd25d52996f690458d93), [`c181c9a`](https://github.com/noctcore/auth/commit/c181c9a7ab5d1c80ab47adcaac5cbcabb1617c89), [`5144b55`](https://github.com/noctcore/auth/commit/5144b55b2e39d1dd82a71c3fdbfbaf184be45046), [`7258600`](https://github.com/noctcore/auth/commit/7258600446e61caaa4b0bcf44d904d4570f62fb1), [`8ca8e82`](https://github.com/noctcore/auth/commit/8ca8e82e4e136d31ccd46048541921ba567fc7bc), [`1c24674`](https://github.com/noctcore/auth/commit/1c246742eea9b734a74b8989c0f83557accb186a), [`324401b`](https://github.com/noctcore/auth/commit/324401b039d245f21b5dd6f9d0595cf4fabecbc6), [`ec705e8`](https://github.com/noctcore/auth/commit/ec705e8715df9d543c2672922de14a0f3547dd8d)]:
  - @noctcore/auth@0.6.0

## 0.5.0

### Minor Changes

- [#64](https://github.com/noctcore/auth/pull/64) [`2ab09b7`](https://github.com/noctcore/auth/commit/2ab09b7b3769e14fbd72259138592df55a8bb3bb) Thanks [@Shironex](https://github.com/Shironex)! - Add the membership plugin, `@noctcore/auth/membership`, with flows under `auth.membership` (`add`, `changeRole`, `remove`): nobody acts on themselves (`self_target`, by user id), the last member holding an admin role in a scope can be neither demoted nor removed (`last_admin`, decided atomically by the store), the actor's right is read from the store on every call (`canManage`, default: the actor holds an admin role), and every flow first reads the acting session live from the store. Session revocation is opt-in (`revokeSessionsOnChange`, default false) for apps that copy roles into sessions: then an attempted role change to another role, or a removal, revokes every session of the member through the epoch fence (revocation reason `membership-changed`), before and after the write, so an attempt the store refuses (`last_admin`, a stale or missing target) has still revoked them, while adding a member and setting the role a member already holds never revoke. The guards fail closed. The plugin does not scope data.
  
  - New store port `MembershipStore`, with `membershipStoreConformance` and `MemoryMembershipStore` in `@noctcore/auth/testing`.
  - New public error codes `self_target` and `last_admin`. `AUTH_ERROR_TRPC_CODES` in `@noctcore/auth-trpc` maps them to `FORBIDDEN` and `CONFLICT`. Code that switches over every `AuthErrorCode` with a `never` check needs cases for them.
  - New audit event types `membership.added`, `membership.role_changed`, `membership.removed` and `membership.refused`. An audit sink that switches over every type with a `never` check needs cases for them.
  - `SessionAccess` (the plugin context's `sessions`) gains `findActive(id)`, a read of a live session by id, so a plugin can check that the session it was handed is still live. It cannot mint or re-issue anything.

- [#69](https://github.com/noctcore/auth/pull/69) [`5fde7f8`](https://github.com/noctcore/auth/commit/5fde7f814608d51aab840dc57647ed2c77bbb5bd) Thanks [@Shironex](https://github.com/Shironex)! - Only one procedure per HTTP request can write cookies. Every procedure of a tRPC batch shares `ctx.auth`, so two session-writing procedures in one batch (two sign-ins, or a sign-in and a rotation) used to both run: the browser kept the cookie written last, and the other session stayed valid with no browser holding it. Now the first procedure to reach `writesCookies` (or `WritesCookiesMiddleware` on nestjs-trpc) claims the request, and any other marked procedure in the same batch is refused with an `AuthConfigError` before its flow runs. The client sees `internal`. As a backstop, a second `setSession`, `signOut` or `clearSession` call in one request throws before writing.
  
  Behaviour change: a client that batched two cookie-writing mutations (for example with `httpBatchLink`) now gets an error for one of them. Send session-writing mutations one per request, with `httpLink` (through `splitLink`, as the docs show). Procedures without the marker share a batch as before.

### Patch Changes

- Updated dependencies [[`fb9f5d8`](https://github.com/noctcore/auth/commit/fb9f5d80dcdc515ff0e09b453c18136adddbd6ca), [`76717de`](https://github.com/noctcore/auth/commit/76717de578fbd4f83973dcf544acafeb1d5c9dad), [`5b79f16`](https://github.com/noctcore/auth/commit/5b79f16f9a597db92131f6684114c9f872cac4f5), [`c09f611`](https://github.com/noctcore/auth/commit/c09f611bc86253f33220e6d6ace54743de5cc1af), [`57440a0`](https://github.com/noctcore/auth/commit/57440a046b8f63cbca56f273ac611a8d6d391ebb), [`2ab09b7`](https://github.com/noctcore/auth/commit/2ab09b7b3769e14fbd72259138592df55a8bb3bb), [`e73f7a0`](https://github.com/noctcore/auth/commit/e73f7a0096808eb2fa9f705fe6c32983fb752e08)]:
  - @noctcore/auth@0.5.0

## 0.4.0

### Patch Changes

- Updated dependencies [[`a78168e`](https://github.com/noctcore/auth/commit/a78168e668f7add8256d44596bd29a6455f61dd1)]:
  - @noctcore/auth@0.4.0

## 0.3.0

### Minor Changes

- [#54](https://github.com/noctcore/auth/pull/54) [`8544dd8`](https://github.com/noctcore/auth/commit/8544dd802138668f127a19d2967878767fc3388b) Thanks [@Shironex](https://github.com/Shironex)! - Add `@noctcore/auth-trpc`, the tRPC adapter. `createAuthContext` checks its options at boot and builds `ctx.auth` once per request on the fetch or Node adapters: the session validated through the core, the request meta with the client IP through the trusted hops (at most 16), and `setSession`, `signOut` and `clearSession`, which write the cookies with a CSRF token bound to the new session or pre-session. `createAuthMiddlewares(t)` returns `publicProcedure` and `protectedProcedure` plus `csrf`, `authed`, `freshAuth`, `role`, `rateLimited` and `writesCookies`, the only way to the cookie writers (`setSession`, `signOut` and `clearSession` are on `ctx.auth` only after it, typed as `AuthWriter`, and refuse at run time anywhere else), which also refuses a streamed batch (detected as tRPC does, from `trpc-accept` or `Accept`) and a subscription before the flow runs; every session check also runs the CSRF check on mutations, and `rateLimited` refuses when the counter store is down. `toTRPCError` maps every `AuthErrorCode` from the public code only (an unknown code becomes `internal`), and `authErrorFormatter` never sends a stack, answers input errors with paths and issue codes, a body that does not parse and the codes `PARSE_ERROR`, `METHOD_NOT_SUPPORTED`, `UNSUPPORTED_MEDIA_TYPE`, `PAYLOAD_TOO_LARGE` and `NOT_FOUND` with a fixed message, and internal errors with `internal`. Zod 4 input and output schemas for every auth flow, with outputs that strip unknown keys. `assertProceduresGuarded` and `assertNoSecretQueries` fail on an unguarded procedure and on a query that carries a secret. For nestjs-trpc, `AuthGuardMiddleware` is closed unless a procedure's meta says `auth: 'public'`, with `WritesCookiesMiddleware`, `RoleMiddleware`, `FreshAuthMiddleware` and `RateLimitMiddleware` running the same bodies. Peers: `@trpc/server` 11.22.1 or later within 11, and `zod` 4.3 or later within 4.

### Patch Changes

- Updated dependencies [[`ceaae4c`](https://github.com/noctcore/auth/commit/ceaae4c11e265c833e34375e829cf34205cb07a5)]:
  - @noctcore/auth@0.3.0
