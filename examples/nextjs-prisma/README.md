# Example: Next.js App Router with Prisma and Redis

A Next.js 16 app on `@noctcore/auth-nextjs`: email verification, two-step sign-in with remembered devices and recovery codes, GitHub sign-in, and API keys for scripts. Forms post to Server Actions wrapped by `nextAuth.action`, Route Handlers are wrapped by `nextAuth.route`, and the proxy only checks that a cookie is there.

> Tested against @noctcore/auth 0.19.0 in CI. [Report a problem](https://github.com/noctcore/auth/issues/new?labels=area%3A+example)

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
| @fontsource-variable/manrope | 5.3.0 |
| @fontsource/dm-mono | 5.3.0 |
| @noctcore/auth | ^0.19.0 |
| @noctcore/auth-nextjs | ^0.19.0 |
| @noctcore/auth-prisma | ^0.19.0 |
| @noctcore/auth-redis | ^0.19.0 |
| @node-rs/argon2 | 2.2.2 |
| @playwright/test | 1.66.0 |
| @prisma/adapter-pg | 7.10.1 |
| @prisma/client | 7.10.1 |
| ioredis | 6.1.0 |
| next | 16.5.0 |
| pg | 8.23.1 |
| prisma | 7.10.1 |
| react | 19.3.1 |
| react-dom | 19.3.1 |
| tsx | 4.23.16 |
| typescript | 5.9.3 |
| uqr | 0.1.3 |
| vitest | 5.1.2 |
<!-- kit-stack:end -->

## Get it

```sh
npx degit noctcore/auth/examples/nextjs-prisma my-app
cd my-app
```

The kit on `main` follows `main`, so it can use a change that is not released yet. For a copy that matches a release, add its release tag: `npx degit noctcore/auth/examples/nextjs-prisma#v<version> my-app`. A tag copy works from v0.15.2 on.

## Run it in under 5 minutes

You need Node 22.12 or later, and Docker for the services:

```sh
cp .env.example .env          # then set AUTH_SECRET, CSRF_SECRET (openssl rand -hex 32) and TOTP_KEY (openssl rand -base64 32)
docker compose up -d --wait   # Redis and PostgreSQL from docker-compose.yml
npm install                   # also generates the Prisma client
npm run db:push               # creates the tables in the public schema
npm run dev                   # http://localhost:3100
```

Bun works the same way (`bun install`, `bun run db:push`, `bun run dev`). The `.devcontainer` folder opens the kit in a dev container with the services next to it. The dev server and `npm start` listen on 127.0.0.1 only.

`SECURE_COOKIES=false` (set in `.env.example`) is for plain HTTP on localhost only: in production the cookies are `__Host-` prefixed and need HTTPS. `next build` needs the secrets too, since the actions are wrapped when their modules load. Mail is printed to stdout: the verification code, the confirmation link and the reset link are there. `TRUST_PROXY` is the number of reverse proxies in front of Next.js that append to `X-Forwarded-For`; with `NODE_ENV=production` the app refuses to start without it (unless `APP_ENV=test`, which the end-to-end suite sets). `APP_ORIGIN` (default `http://localhost:3100`) is the one origin allowed to post. Do not set `APP_ENV=test` in production: besides the `TRUST_PROXY` requirement it also disables the refusal of the GitHub stand-in (`E2E_GITHUB_ORIGIN`), which decides where the browser is sent as well as where the server calls.

GitHub sign-in stays off (its routes answer 404 and the buttons are hidden) until you register an OAuth app at [github.com/settings/developers](https://github.com/settings/developers) with the callback URL `http://localhost:3100/auth/github/callback` and set `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET`.

To call the API with a key: make one on the account page, then run `API_KEY=nxk_... npm run whoami`.

## What it shows

| Feature | File | Docs page |
| --- | --- | --- |
| The core on Prisma and Redis, its plugins, and the adapter on top (`createNextAuth`) | `src/lib/build-auth.ts`, `src/lib/auth.ts` | [Use with Next.js](https://noctcore.github.io/auth/build/nextjs/) |
| Register and sign in through Server Actions, with the two-step challenge | `src/app/login/actions.ts` | [Use with Next.js](https://noctcore.github.io/auth/build/nextjs/) |
| Email verification by a typed code (`EMAIL_VERIFICATION=code`, the default) | `src/app/account/actions.ts` | [Email verification](https://noctcore.github.io/auth/learn/email-verification/) |
| Email verification by a link that confirms only on a button press (`EMAIL_VERIFICATION=link`) | `src/app/verify-email/actions.ts` | [Email verification](https://noctcore.github.io/auth/learn/email-verification/) |
| Two-step sign-in: setup with a QR code, recovery codes, turning it off | `src/app/account/two-factor/actions.ts` | [Two-step sign-in](https://noctcore.github.io/auth/build/two-factor/) |
| "Remember this device" for 30 days, written with the session | `src/lib/two-factor.ts` | [Second factors](https://noctcore.github.io/auth/learn/second-factors/) |
| A fresh password, then a code (step-up), before a change that weakens the account | `src/lib/proof.ts` | [Second factors](https://noctcore.github.io/auth/learn/second-factors/) |
| Sign-in with GitHub, and linking or unlinking it from the account page | `src/app/auth/github/callback/route.ts` | [GitHub](https://noctcore.github.io/auth/build/github/) |
| API keys: made on the account page, shown once, revoked there | `src/app/account/keys/actions.ts` | [API keys](https://noctcore.github.io/auth/build/api-keys/) |
| A Route Handler that takes only an API key (`route()` in `apiKey` mode) | `src/app/api/v1/account/route.ts` | [API keys](https://noctcore.github.io/auth/learn/api-keys/) |
| A script that calls it with the key | `scripts/whoami.ts` | [API keys](https://noctcore.github.io/auth/build/api-keys/) |
| The account page: the session list and signing other devices out | `src/app/account/page.tsx` | [Sessions and expiry](https://noctcore.github.io/auth/learn/sessions-and-expiry/) |
| A password reset through a mailed link, with a code for a two-step user | `src/app/reset/actions.ts` | [Password reset](https://noctcore.github.io/auth/learn/password-reset/) |
| The presence-only proxy, and a nonce CSP on every page | `src/proxy.ts` | [Use with Next.js](https://noctcore.github.io/auth/build/nextjs/) |
| Each flow and the adapter's attacks in a real browser | `e2e/flows.spec.ts` | [Testing](https://noctcore.github.io/auth/security/testing/) |
| A signed-in browser and a two-step test user, made with `@noctcore/auth/testing` in a Playwright global setup | `e2e/global-setup.ts` | [Testing your app](https://noctcore.github.io/auth/build/testing-your-app/) |

### Every file

- `src/lib/config.ts`: every setting, read and checked once at startup.
- `src/lib/build-auth.ts`: the core, its stores (Prisma for users, tokens and the plugins' tables, Redis for sessions and counters) and the two-step, API key and GitHub plugins, in `buildAuth`, which imports nothing from Next.js so the suite's global setup can build the same auth.
- `src/lib/build-auth.ts`: `aesGcmCipher` from `@noctcore/auth/cipher` encrypts the TOTP secrets at rest, under `TOTP_KEY`.
- `src/lib/auth.ts`: the app's auth from the settings, its one database pool and Redis connection, and `createNextAuth`.
- `src/lib/proof.ts`: the password-then-code proof one request carries before a sensitive change (`withProof`).
- `src/lib/two-factor.ts`: passing a sign-in challenge with this browser's remembered-device cookie.
- `src/lib/csp.ts`, `src/proxy.ts`: the per-response nonce CSP, and the proxy that redirects a cookieless browser and hands out the CSRF cookie.
- `src/lib/cookies.ts`: writing a plugin's cookie from a Server Action.
- `src/lib/messages.ts`, `src/lib/action-state.ts`, `src/lib/routes.ts`: one sentence per refusal code, the shape every action answers with, and the fixed paths the app ever redirects to.
- `src/app/login/`, `src/app/register/`, `src/app/reset/`, `src/app/reset-password/`, `src/app/verify-email/`: the signed-out screens and their actions. Tokens in links ride in the fragment; `src/app/ui/use-fragment.ts` reads it and clears the address bar.
- `src/app/account/`: the account page, one block per feature, with the actions beside them (`actions.ts`, `two-factor/`, `keys/`, `github/`).
- `src/app/auth/github/`: the two Route Handlers of GitHub sign-in: the start and the callback.
- `src/app/api/me/route.ts`, `src/app/api/v1/account/route.ts`: a session route and an API key route.
- `src/app/ui/`: the screen frame, the form that opens the proof prompt in place, fields, the QR code and the top bar.
- `scripts/whoami.ts`: the API key in use, from outside the browser.
- `e2e/`: the Playwright suite, a stand-in for GitHub (`fake-github.ts`, given to `github()` as `baseUrl` and `apiUrl` through `E2E_GITHUB_ORIGIN`; accounts the suite makes store its address as their issuer) and a page on another origin (`foreign-server.ts`). `global-setup.ts` builds `buildAuth` on the same stores with `allowTestHelpers: true`, makes two users with `testUser` and writes a storage state signed in as the first with `testSession`; `test-helpers.spec.ts` starts from that state and answers the second one's challenge with `authenticatorCode`.

## Walkthrough

1. `src/lib/auth.ts`: gives `createNextAuth` a CSRF secret and the one allowed origin, and wraps every action, sign-in included, in `nextAuth.action`. Stops: another site posting to a Server Action with the user's cookies, and login CSRF ([Learn: CSRF](https://noctcore.github.io/auth/learn/csrf/)).
2. `src/app/account/page.tsx`: validates the session through the core with `nextAuth.requireSession()` on every request, whether or not `src/proxy.ts` (a presence-only redirect) ran. Stops: a forged cookie that passes the proxy's presence check reaching protected data ([Learn: Sessions and expiry](https://noctcore.github.io/auth/learn/sessions-and-expiry/)).
3. `src/app/verify-email/confirm-link.tsx`: takes the token from the link's fragment and confirms only when the button posts it. Stops: a mail scanner that fetches every link confirming an address, and the token leaking through a log or a `Referer` header ([Learn: Email verification](https://noctcore.github.io/auth/learn/email-verification/)).
4. `src/app/login/actions.ts`: a user with a second factor gets a challenge, not a session; the code form answers it, and "Remember this device" writes the device cookie with the session (`setSession(issued, { trustedDevice })`). Stops: a stolen password alone signing in ([Learn: Second factors](https://noctcore.github.io/auth/learn/second-factors/)).
5. `src/lib/proof.ts`: turning the second factor off, new recovery codes, a new API key, linking GitHub and signing devices out ask for a recent password, and with two-step sign-in on a code proved in this session too, in place in the form. Stops: someone at an unlocked, signed-in browser or holding only the password weakening the account ([Learn: Second factors](https://noctcore.github.io/auth/learn/second-factors/)).
6. `src/app/account/actions.ts`: a two-step user changing the password gives the current password first (it renews the session) and then a code. Stops: a password change becoming a way around the second factor ([Learn: Passwords](https://noctcore.github.io/auth/learn/passwords/)).
7. `src/app/auth/github/callback/route.ts`: checks the state cookie, matches the account by GitHub's user id, sends a two-step user to the code page, and lands only on fixed paths. Stops: an attacker's GitHub login being attached to the victim's session, and an open redirect through the flow ([Learn: Account linking](https://noctcore.github.io/auth/learn/account-linking/)).
8. `src/app/account/keys/actions.ts`: shows a new key once and stores only its hash; `src/app/api/v1/account/route.ts` takes it only from the `Authorization` header, with a scope the owner's role still permits. Stops: a leaked key table being used, and a key outliving the rights of its owner ([Learn: API keys](https://noctcore.github.io/auth/learn/api-keys/)).
9. `src/proxy.ts`: serves every page with a fresh nonce in a CSP that has no `unsafe-inline` or `unsafe-eval`, and `next.config.ts` sends `Referrer-Policy: same-origin` site-wide plus `Referrer-Policy: no-referrer` on the token pages. Stops: injected script running, and tokens in links leaking to other sites ([Learn: Why tokens are hashed](https://noctcore.github.io/auth/learn/why-tokens-are-hashed/)).
10. `src/lib/config.ts`: requires `TRUST_PROXY` in production and refuses the GitHub stand-in there. Stops: a client choosing its own IP through `X-Forwarded-For` to dodge the per-IP limits ([Learn: Trust proxy and client IPs](https://noctcore.github.io/auth/learn/trust-proxy-and-client-ips/)).

## Make it yours

- Put your pages and actions next to the existing ones and wrap each action in `nextAuth.action` and each Route Handler in `nextAuth.route`; add `/account`-style paths to `protect` in `src/proxy.ts` only as a convenience redirect.
- Add your own columns to the user model in `prisma/schema.prisma` and map them in `prismaStores` (`src/lib/auth.ts`); `role` is the example, and `KEY_RIGHTS` there says which key scopes each role may hold.
- Add scopes to `ACCOUNT_SCOPES` (`src/lib/routes.ts`) and an API key route per scope under `src/app/api/v1/`.
- Swap the mail printer (`src/lib/mailer.ts`) for a real mailer.
- Set `TRUST_PROXY`, `APP_ORIGIN` and, for GitHub, a production OAuth app's credentials for your deployment.

### What this kit leaves out

- Migrations: `npm run db:push` creates the tables. Use `prisma migrate` in an app that keeps data.
- A real mailer, its templates and a queue.
- Changing the email address, passkeys, and providers other than GitHub (the plugins exist: see the docs).
- Requiring two-step sign-in for a role (`enforcement`), and an admin screen.
- Rate limits of its own on the API key route beyond the core's.
- Key rotation for `TOTP_KEY`: `aesGcmCipher` takes several keys by id, the kit uses one.

## Tests and updating

- `npm test` runs the unit tests (the settings in `src/lib/config.ts`).
- `npm run test:integration` creates the tables, downloads Chromium for Playwright, builds the app with `next build` and runs the Playwright suite against `next start`. It starts the build twice: on port 3100 as configured (verification by code) and on port 3102 with `EMAIL_VERIFICATION=link`, a short `FRESH_AUTH_AGE` and GitHub off. A stand-in for GitHub listens on 3103 and a page on another origin on 3101. The specs: `e2e/flows.spec.ts` (sign-in, sessions, reset), `e2e/email.spec.ts`, `e2e/two-factor.spec.ts`, `e2e/github.spec.ts`, `e2e/api-keys.spec.ts` (it runs `scripts/whoami.ts`), `e2e/test-helpers.spec.ts` (the users and the signed-in browser `e2e/global-setup.ts` makes before the specs), and the adapter's attacks A123 to A126 plus the CSP checks in `e2e/attacks.spec.ts`. It uses the services in `DATABASE_URL` and `REDIS_URL`, or the ports `docker compose` publishes when they are unset.
- `npm run test:e2e` runs the suite again once the tables and Chromium are there.

The kit depends on `@noctcore/*` through caret ranges (`^<version>`) of the version named in the header line above. To update, bump those ranges and the pinned dependencies in `package.json` together, then run `npm install` and `npm test`.

### Updating the schema

The `Auth*` models in `prisma/schema.prisma` are copies of the ones in `node_modules/@noctcore/auth-prisma/prisma/auth.prisma` (a stable path the package keeps). After you upgrade `@noctcore/auth-prisma`, copy the models you use again, replacing the old ones, and apply the change with `npm run db:push` (or your own migration command). Models of your own stay as they are. In the repository, `scripts/kit-schemas.test.ts` fails when a kit's copy differs from the shipped one.

### Inside the noctcore/auth repository

`bun run services:up` at the root starts the services. The examples share one database with the adapters' tests, so run this example's scripts through `bun scripts/run-example.ts nextjs-prisma <script>` from the root (for example `bun scripts/run-example.ts nextjs-prisma test:integration`), which gives it a Postgres schema of its own.
