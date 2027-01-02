# Example: node:http with Prisma and Redis

The all-plugins reference API on `@noctcore/auth` with no framework: sign-up, sign-in, verify the address by code or link, password reset, two-factor, provider sign-in, API keys, device codes, organisations, invitations, email change and CSRF, each in its own file under `src/` so you can copy one.

> Tested against @noctcore/auth 0.20.0 in CI. [Report a problem](https://github.com/noctcore/auth/issues/new?labels=area%3A+example)

<!-- noctcore-auth-rules:start -->

**Rules for code that uses @noctcore/auth**

- Call `createAuth` once, at startup, in one module, and import the result. Never call it inside a request handler.
- Close every route by default and open a route on purpose. NestJS: `AuthModule` registers `SessionGuard` globally, so mark public routes `@Public()`. Next.js: wrap actions and Route Handlers in the adapter's `action` and `route`, which need a session unless the entry says `session: 'optional'`, and call `requireSession` in every page that shows private data. tRPC: there is no global guard, so build procedures on `protectedProcedure`, use `publicProcedure` only for public ones, never a bare `t.procedure`, and call `assertProceduresGuarded(router)` in a test; with nestjs-trpc, register `AuthGuardMiddleware` in `globalMiddlewares`, which is closed by default and opened per procedure with meta `auth: 'public'`. node:http with no adapter: call `auth.validateRequest` in every handler that needs a user. Do not guard only in a proxy or middleware: it can be skipped.
- Send every state-changing request through the CSRF check: the adapter's, or with no adapter (node:http) the check the Node server guide shows, for every unsafe method. In tRPC, change state only in mutations: queries are not CSRF-checked. Do not turn the check off, and do not exempt a route to make a client work; only a route that reads no cookie, such as a webhook that verifies a signature, may be exempt.
- Never log a session id or cookie, a mailed token or code, an API key, an OAuth token, a two-factor secret or recovery code, a password or a server secret, not even in a debug line or an error message.
- Set `trustedHops` to exactly the number of proxies you run in front of the app that append to `X-Forwarded-For` (the NestJS and tRPC adapters also take a list of their addresses). A higher count lets the client choose its own IP. Next.js: never 0 in production, because Next.js gives the app no socket address and with 0 a client that sends its own header chooses its IP; put a proxy that sets `X-Forwarded-For` in front and count it. node:http: pass `trustedHops` to `clientIp`; 0 ignores the header, which is right only when nothing is in front.

Before you go live, read [Going to production](https://noctcore.github.io/auth/start/going-to-production/).
<!-- noctcore-auth-rules:end -->

## Stack

<!-- kit-stack:start -->
| Package | Version |
| --- | --- |
| Node.js | >=22.12 |
| @noctcore/auth | ^0.20.0 |
| @noctcore/auth-prisma | ^0.20.0 |
| @noctcore/auth-redis | ^0.20.0 |
| @node-rs/argon2 | 2.2.2 |
| @playwright/test | 1.66.0 |
| @prisma/adapter-pg | 7.10.1 |
| @prisma/client | 7.10.1 |
| ioredis | 6.1.0 |
| pg | 8.23.1 |
| prisma | 7.10.1 |
| tsx | 4.23.16 |
| typescript | 5.9.3 |
| vitest | 5.1.2 |
<!-- kit-stack:end -->

## Get it

```sh
npx degit noctcore/auth/examples/basic my-app
cd my-app
```

The kit on `main` follows `main`, so it can use a change that is not released yet. For a copy that matches a release, add its release tag: `npx degit noctcore/auth/examples/basic#v<version> my-app`. A tag copy works from v0.15.1 on.

## Run it in under 5 minutes

You need Node 22.12 or later, and Docker for the services:

```sh
cp .env.example .env          # then set AUTH_SECRET and CSRF_SECRET (openssl rand -hex 32), TOTP_KEY (openssl rand -base64 32)
docker compose up -d --wait   # Redis and PostgreSQL from docker-compose.yml
npm install                   # also generates the Prisma client
npm run db:push               # creates the tables in the public schema
npm start                     # http://localhost:3000
```

Bun works the same way (`bun install`, `bun run db:push`, `bun run start`). The `.devcontainer` folder opens the kit in a dev container with the services next to it. Mail is printed to stdout.

## What it shows

| Feature                                                                                                   | File                                             | Docs page                                                                       |
| --------------------------------------------------------------------------------------------------------- | ------------------------------------------------ | ------------------------------------------------------------------------------- |
| Sign-up, the same answer for a new and a taken address                                                    | `src/routes/sign-up.ts`                          | [A Node server](https://noctcore.github.io/auth/build/node-server/)             |
| Sign-in, the session list, re-authentication and sign-out                                                 | `src/routes/sign-in.ts`                          | [A Node server](https://noctcore.github.io/auth/build/node-server/)             |
| Verify the address by code (default), by link, or either from one mail; a link spends only on POST                          | `src/routes/verify-email.ts`                     | [Email verification](https://noctcore.github.io/auth/learn/email-verification/) |
| Password reset: a link page that reads the token from the fragment, then apply                            | `src/routes/password-reset.ts`, `src/pages.ts`   | [Password reset](https://noctcore.github.io/auth/learn/password-reset/)         |
| Two-factor: enrol, challenge on login, recovery codes, trusted devices, step-up                           | `src/routes/two-factor.ts`, `src/auth.ts`        | [Two-factor](https://noctcore.github.io/auth/build/two-factor/)                 |
| Sign-in through OpenID Connect, Google, GitHub and Discord                                                | `src/routes/oauth.ts`                            | [OAuth and OIDC](https://noctcore.github.io/auth/build/oidc/)                   |
| API keys, read from a Bearer header                                                                       | `src/routes/api-keys.ts`                         | [API keys](https://noctcore.github.io/auth/build/api-keys/)                     |
| A CLI signing in with a device code and receiving an API key                                              | `src/routes/device-code.ts`, `src/device-cli.ts` | [Device-code login](https://noctcore.github.io/auth/build/device-code/)         |
| Organisation members behind the membership guards                                                         | `src/routes/orgs.ts`, `src/roles.ts`             | [Membership guards](https://noctcore.github.io/auth/build/membership/)          |
| Invitations on top of the membership routes                                                               | `src/routes/invitations.ts`                      | [Invitations](https://noctcore.github.io/auth/build/invitations/)               |
| Email change with a code to the new address and a revert link to the old one                              | `src/routes/email-change.ts`                     | [Email change](https://noctcore.github.io/auth/build/email-change/)             |
| CSRF protection on every unsafe request                                                                   | `src/csrf.ts`                                    | [CSRF](https://noctcore.github.io/auth/learn/csrf/)                             |
| Argon2id hashing, Prisma stores for users, tokens and the plugins, Redis stores for sessions and counters | `src/auth.ts`                                    | [Getting started](https://noctcore.github.io/auth/start/getting-started/)       |
| The request pipeline: parse, session, CSRF, route                                                         | `src/app.ts`                                     | [A Node server](https://noctcore.github.io/auth/build/node-server/)             |
| The end-to-end tests against real services                                                                | `tests/e2e.int.test.ts`                          | [Testing](https://noctcore.github.io/auth/security/testing/)                    |
| Test users and signed-in sessions from `@noctcore/auth/testing`, used against the app                     | `tests/test-helpers.int.test.ts`                 | [Testing your app](https://noctcore.github.io/auth/build/testing-your-app/)     |

Every route file exports one function that returns the routes of its feature (`{ method, path, handler }`), and `src/app.ts` adds them to a list. To copy a feature, take its file, the plugin it needs from `src/auth.ts`, and its Prisma models from `prisma/schema.prisma`.

### Verifying the address: code, link or both

`createApp` sends an 8-digit code by default (`POST /api/verify-email`); give it `emailVerification: 'link'` and the mail carries `<origin>/verify-email#<token>` instead. The link opens a page with a button (a GET only renders it, so a mail scanner that fetches the link spends nothing), and the button posts the token to `POST /api/verify-email/link`, which counts only from a signed-in session of the same account. `tests/verify-email-link.int.test.ts` runs the link mode.

With `emailVerification: 'both'` one mail carries the code and the link, and both routes answer. They are one verification: whichever is used first verifies the address, and the other is spent with it. `tests/verify-email-both.int.test.ts` runs that mode.

### Password reset

`POST /api/password/forgot` answers the same for every address. The mailed link is `<origin>/reset-password#<token>`: the token is in the fragment, so no server, access log or `Referer` header sees it, and the page sets `Referrer-Policy: no-referrer` as well. The page reads the token in the browser and posts it with the new password to `POST /api/password/reset`, which ends every session of the account. An account with a second factor sends a code too. `tests/password-reset.int.test.ts` runs it.

### Two-factor

Turn it on from a signed-in session: `POST /api/2fa/enroll` returns a secret and an `otpauth://` URI for a QR code, and `POST /api/2fa/confirm` with the first code turns it on and returns ten recovery codes, once. The TOTP secrets are stored as AES-256-GCM ciphertext (`aesGcmCipher` from `@noctcore/auth/cipher` in `src/auth.ts`, key `TOTP_KEY`) in `PrismaTwoFactorStore`'s tables. After that a password login answers `{ challenge, methods }` and `POST /api/login/second-factor` finishes it with a code, a recovery code, or (with `remember_device`) the trusted-device cookie. Sensitive actions ask for a step-up: the device-approval route answers `second_factor_required` until the request carries `second_factor` or the session holds a step-up from `POST /api/2fa/step-up`; the email change and the reset work the same way. A provider sign-in for such an account redirects to `/sign-in/second-factor?returnTo=...#<challenge>` (the challenge is in the fragment), a page that posts it with a code (and a "remember this device" box that sets the trusted-device cookie), then goes to `returnTo` only if it is a path on this origin. `tests/two-factor.int.test.ts` and `tests/oauth.int.test.ts` run all of it with real TOTP codes (the app takes a `clock`, so the tests move to the next 30-second step instead of waiting).

### Invitations and email change

An owner or admin invites an address with `POST /api/orgs/:org/invitations { email, role }` (an admin cannot invite an owner, nobody invites a role the app does not know). The mail links `<origin>/invite#<token>`; the page offers "join with my account" (`POST /api/invitations/accept`, the signed-in address must match) and "create an account and join" (`POST /api/invitations/register`). Accepting seats the person with the invited role. `tests/invitations.int.test.ts` runs it.

`POST /api/email/change { new_email }` needs a fresh session (`POST /api/reauthenticate` after the window) and mails a code to the new address only; `POST /api/email/change/confirm { code }` switches the address, ends every other session and mails the old address a revert link, `<origin>/revert-email-change#<token>`, whose page posts to `POST /api/email/change/revert`. `tests/email-change.int.test.ts` runs it.

### Sign-in through a provider

Sign-in through an OpenID Connect provider (`@noctcore/auth/oauth`) is on when `createApp` gets `oidc` (issuer, client id and secret, and the `redirect_uri` registered with the provider). The routes are under `/api/oauth/idp/`, listed at the top of `src/routes/oauth.ts`. `tests/oauth.int.test.ts` runs sign-up, sign-in, linking and unlinking against `testOidcProvider` from `@noctcore/auth/testing`, a provider in the test process that the unchanged `oidc` settings reach through their `fetch`, so no real provider is called.

Google, GitHub and Discord are on when `createApp` gets their credentials in `providers` (`npm start` reads `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`, and the same for `GITHUB_` and `DISCORD_`), with the routes under `/api/oauth/google/`, `/api/oauth/github/` and `/api/oauth/discord/`; register `<APP_ORIGIN>/api/oauth/<id>/callback` as the redirect URI at each. `tests/providers.int.test.ts` signs up and signs in through all three against fakes in the test process (`tests/fixture-providers.ts`).

### CSRF

Every unsafe request (except the two device-code CLI routes, which read no cookie) needs an allowed `Origin`, `Sec-Fetch-Site: same-origin` whenever the browser sends it, and an `X-CSRF-Token` header matching the `csrf` cookie, signed and bound to the current session (a new token is handed out whenever the session changes). The pages the mailed links open fetch `GET /api/csrf` first, which binds a token to a per-browser pre-session cookie.

### A CLI login

`APP_URL=http://localhost:3000 npm run device-cli` starts a login and prints the code; sign in, send `POST /api/device/approve` with `{ user_code, started_on_my_device: true }`, and the CLI's next poll gets the key, which `GET /api/keys/whoami` accepts as `Authorization: Bearer <key>`. The two CLI routes (`/api/device/code`, `/api/device/token`) read no cookie and skip the CSRF check (`csrf: false` on their routes); the approval routes keep it, and ask a user with a second factor for a code. `tests/device-code.int.test.ts` runs the scripted CLI against the app.

## Walkthrough

1. `src/auth.ts`: hashes passwords with Argon2id (`argon2id()` in `createAuth`). Stops: a leaked table of password hashes being cracked offline ([Learn: Passwords](https://noctcore.github.io/auth/learn/passwords/)).
2. `src/csrf.ts`: refuses every unsafe request unless the `Origin` is the app's own, `Sec-Fetch-Site` agrees and the `X-CSRF-Token` header matches a signed cookie token bound to the session (or, before sign-in, to a per-browser pre-session id). Stops: another site making the user's browser send a request with the cookie attached, login CSRF included ([Learn: CSRF](https://noctcore.github.io/auth/learn/csrf/)).
3. `src/http.ts`: answers every failure through `toPublicError`, so an unknown address and a wrong password get the same code, and sends every answer through `enforceNoStore`, which makes it `private, no-store`. Stops: a list of addresses telling the attacker who has an account, and a cache in front of the app handing one visitor's session response to another ([Learn: Enumeration](https://noctcore.github.io/auth/learn/enumeration/)).
4. `src/routes/password-reset.ts`: sends the reset link with the token in the URL fragment (`urls.resetPassword`, set in `src/auth.ts`), serves a page that spends nothing on load, and sets `Referrer-Policy: no-referrer`. Stops: a reset token leaking through access logs or a `Referer` header ([Learn: Password reset](https://noctcore.github.io/auth/learn/password-reset/)).
5. `src/routes/verify-email.ts`: in link mode, renders a page with a button on GET and spends the token only on the POST the button sends. Stops: a mail scanner that fetches the link verifying an address nobody confirmed ([Learn: Email verification](https://noctcore.github.io/auth/learn/email-verification/)).
6. `src/routes/two-factor.ts`: answers a password login for an account with a factor with a challenge and no session, encrypts the TOTP secret with the user id as associated data (`aesGcmCipher` from `@noctcore/auth/cipher`, wired in `src/auth.ts`), and asks for a step-up before sensitive actions. Stops: a stolen password or session being enough to take the account over ([Learn: Second factors](https://noctcore.github.io/auth/learn/second-factors/)).
7. `src/routes/invitations.ts`: invites only with a role the inviter may hand out (`mayManage` in `src/roles.ts`, read from the store on every call), puts the link's token in the fragment and accepts only into the account with the invited, verified address. Stops: an invitation becoming a way to take a seat or an owner role, or a leaked link joining the wrong person ([Learn: Invitations](https://noctcore.github.io/auth/learn/invitations/)).
8. `src/routes/email-change.ts`: needs a fresh session, mails the code to the new address only, ends every other session on confirmation, and mails the old address a revert link. Stops: a stolen session moving the account to the attacker's address for good ([Learn: Email change](https://noctcore.github.io/auth/learn/email-change/)).
9. `src/auth.ts`: wires the membership plugin with a `canManage` rule, reading roles from the store on every request instead of copying them into sessions. Stops: a removed or demoted member keeping their old privileges in a session that is still alive ([Learn: Revocation races](https://noctcore.github.io/auth/learn/revocation-races/)).
10. `src/routes/device-code.ts`: refuses to approve a device login unless the request says `started_on_my_device: true`, then calls `auth.deviceCode.approve`, which needs a fresh session and, with a factor, a second-factor code (`src/device-cli.ts` is the CLI side). Stops: an attacker starting a login on their own machine and getting the victim to approve it ([Learn: Device codes](https://noctcore.github.io/auth/learn/device-codes/)).

## Make it yours

- Keep the order in `src/app.ts`'s request handler (parse, session, CSRF, route) and replace the route files with your own. Each feature is one file: delete the ones you do not need together with their plugin in `src/auth.ts` and their tables in `prisma/schema.prisma`.
- `trustedHops: 0` (the `trustedHops` option) is right with no proxy only: behind one, count the proxies as the [trust proxy page](https://noctcore.github.io/auth/learn/trust-proxy-and-client-ips/) says.
- Swap the mail printer for a real mailer (`mailer` in `createAuth`), and keep the key in `TOTP_KEY` in your secret store; rotating it means adding a key to the `aesGcmCipher` call in `src/auth.ts` and making it current.
- Add your own columns to the user model and map them in `prismaStores`.

### What this kit leaves out

- A front end. The pages are the minimum the mailed links need (reset, verify, invitation, second factor, revert); sign-up, sign-in, settings and the device approval screen are yours, and call the JSON routes.
- Forcing a second factor. Nobody has to enrol; the plugin's `required` or `enforcement` options (with a grace window) are in the [two-factor guide](https://noctcore.github.io/auth/build/two-factor/).
- The enrolment challenge at login (`methods: ['enroll']`), which only `required` produces, and importing TOTP users from an earlier scheme.
- A password-reset page that checks the link before it shows the form (`auth.inspectPasswordReset`), reset by code, and email change by link (it uses the code kind).
- Verification by code and by link in one app: the core runs one kind, so the example picks one with an option.
- Sending real mail. `mailer` prints the event type and the recipient, which is also why the tests read the codes and links from a recording mailer.
- Captcha, breach checking of passwords (`breachCheck: false` here), audit logging and a real logger.
- An admin view for support: lockout admin, `twoFactor.reset` and `clearEmailRevertLockout` are in the package but not routed.
- Cleanup jobs: expired token, session and step-up rows are never read as live, but the sweeps named in the Prisma adapter's README are yours to schedule.

## Tests and updating

`npm test` runs the unit tests. `npm run test:integration` downloads Chromium for Playwright, then runs the end-to-end tests against the services in `DATABASE_URL` and `REDIS_URL`, among them `tests/pages.int.test.ts`, which opens each link page (reset, verify, invitation, second factor, revert) in a headless browser with its token in the fragment, clicks the button and fails on any content security policy violation; screenshots land in `test-results/pages/`. `tests/test-helpers.int.test.ts` makes its users with `testUser` and signs them in with `testSession` from `@noctcore/auth/testing` (the app passes `allowTestHelpers: true` only in the tests, through `createApp`), then calls the app with the cookies and CSRF token they answer, and opens it in a browser from the Playwright storage state. `npm run bench:stores` compares the Redis and PostgreSQL session and counter stores on your machine.

The kit depends on `@noctcore/*` through caret ranges (`^<version>`) of the version named in the header line above. To update, bump those three ranges and the pinned dependencies in `package.json` together, then run `npm install` and `npm test`.

### Updating the schema

The `Auth*` models in `prisma/schema.prisma` are copies of `node_modules/@noctcore/auth-prisma/prisma/auth.prisma` (a stable path the package keeps). After you upgrade `@noctcore/auth-prisma`, copy the models you use again, replacing the old ones, and apply the change with `npm run db:push` (or your own migration command). Models of your own stay as they are. In the repository, `scripts/kit-schemas.test.ts` fails when a kit's copy differs from the shipped one.

### Inside the noctcore/auth repository

`bun run services:up` at the root starts the services. The examples share one database with the adapters' tests, so run this example's scripts through `bun scripts/run-example.ts basic <script>` from the root (for example `bun scripts/run-example.ts basic test:integration`), which gives it a Postgres schema of its own.
