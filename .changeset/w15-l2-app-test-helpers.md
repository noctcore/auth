---
'@noctcore/auth': minor
---

Sign users in from an app's own tests: `testUser`, `testSession`, `authenticatorCode`, a test captcha and an in-memory OpenID Connect provider in `@noctcore/auth/testing`, refused in production.

Behaviour change: `createAuth` now refuses to start in a process that loaded `@noctcore/auth/testing` (its entry point, or one of its memory stores or fakes) unless the config says `allowTestHelpers: true`, and under `NODE_ENV=production` it refuses that process, a config holding a test helper, and the flag itself.

Action needed: every test that builds an auth with the memory stores, the fakes or the new helpers passes `allowTestHelpers: true` in the config it gives `createAuth`, from the test code, never from an environment variable. An app whose own factory builds the auth takes the flag as an argument for its tests, as the starter kits do.

Docs: /build/testing-your-app/

`testUser({ auth, email, password?, verified?, twoFactor?, captchaToken? })` makes the account through `auth.register`, so the email rules, the password policy, the captcha, the limits and the hooks apply; `verified` redeems a verification link through `auth.verifyEmailLink`, and `twoFactor` enrolls a TOTP factor through the two-factor plugin and answers its secret and recovery codes. `testSession({ auth, userId, attributes?, secondFactor?, rememberMe?, csrf? })` issues a session through the core's issue path, so the epoch fence, the `sessionAttributes` hooks, the attribute schema and the `beforeSessionCreate` hooks apply, and answers the cookies, a `Cookie` header, the CSRF token bound to the session (with `csrf`) and a Playwright storage state. `secondFactor` is `'none'`, `'verified'` (the sign-in a passed challenge issues) or `'pending'` (an enrollment started). `IssueOptions` of the plugin context gains an optional `attributes` the session starts from, which the hooks and the schema see as on any sign-in.

`testCaptcha()` passes one fixed token (`TEST_CAPTCHA_TOKEN`, or the one given), compared in constant time as a string, refuses every other, and refuses every token once `NODE_ENV` says production. `testOidcProvider()` serves discovery, a key set and a token endpoint from memory with a key derived from a seed, checks the code, the `redirect_uri`, the PKCE verifier and the client, and answers an ES256 ID token; its `provider()` goes into `oauth({ providers })`, its `approve(url)` is the authorization endpoint, and it never opens a socket. A token it signs fails at a normal provider setup, whose key set is the real provider's.

The record of the import is a non-configurable property on `globalThis` under a `Symbol.for` key, so a second copy of the package sees it, and the memory stores and fakes write it again when one is made, so a bundle that dropped the entry point's own call is still refused once it makes one (`check:package` runs the refusal against the packed package, from ESM, CommonJS and an esbuild bundle). Each helper refuses to run under production, and `testUser` and `testSession` refuse an auth made without the flag or a copy of one. The starter kits' end-to-end suites use the helpers: the Node kit against Postgres and Redis, and the Next.js Prisma kit from a Playwright global setup. Attack tests A244 to A247.
