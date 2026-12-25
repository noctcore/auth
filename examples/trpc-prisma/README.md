# Example: tRPC and a browser client on Postgres

A tRPC 11 server on the fetch adapter with `@noctcore/auth-trpc`, and a small browser client (plain TypeScript and Vite, no UI library) for every flow: register, sign in, two-step sign-in, email verification, password reset, password change and the session list. Every store is on Postgres through Prisma: no Redis.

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
| @noctcore/auth-prisma | ^0.19.0 |
| @noctcore/auth-trpc | ^0.19.0 |
| @node-rs/argon2 | 2.2.2 |
| @playwright/test | 1.66.0 |
| @prisma/adapter-pg | 7.10.1 |
| @prisma/client | 7.10.1 |
| @trpc/client | 11.35.1 |
| @trpc/server | 11.35.1 |
| pg | 8.23.1 |
| prisma | 7.10.1 |
| tsx | 4.23.16 |
| typescript | 5.9.3 |
| uqr | 0.1.3 |
| vite | 8.4.4 |
| vitest | 5.1.2 |
| zod | 4.6.7 |
<!-- kit-stack:end -->

## Get it

```sh
npx degit noctcore/auth/examples/trpc-prisma my-app
cd my-app
```

The kit on `main` follows `main`, so it can use a change that is not released yet. For a copy that matches a release, add its release tag: `npx degit noctcore/auth/examples/trpc-prisma#v<version> my-app`. A tag copy works from v0.15.2 on.

## Run it in under 5 minutes

You need Node 22.12 or later, and Docker for the database:

```sh
cp .env.example .env          # then set AUTH_SECRET, CSRF_SECRET and TOTP_KEY (commands in the file)
docker compose up -d --wait   # PostgreSQL from docker-compose.yml, nothing else
npm install                   # also generates the Prisma client
npm run db:push               # creates the tables in the public schema
npm run dev                   # http://localhost:3200, with Vite in the same server
```

Bun works the same way (`bun install`, `bun run db:push`, `bun run dev`). The `.devcontainer` folder opens the kit in a dev container with the database next to it. For production, `npm run build` writes the client to `dist/client` and `npm start` serves it and the API from one process.

Mail is printed to stdout, links and codes included, so the flows work on your machine. `SECURE_COOKIES=false` (set in `.env.example`) is for plain HTTP on localhost only: in production the cookies are `__Host-` prefixed and need HTTPS. `TRUST_PROXY` is the number of reverse proxies in front of the server that append to `X-Forwarded-For`; with `NODE_ENV=production` the server refuses to start without it. `APP_ORIGIN` (default `http://localhost:3200`) is the one origin allowed to send mutations. `LISTEN_HOST` (default `127.0.0.1`) sets the interface the server listens on (use `0.0.0.0` in a container). `EMAIL_VERIFICATION` picks how a new address proves itself: `link` (the default) or `code`.

## What it shows

| Feature | File | Docs page |
| --- | --- | --- |
| The core with every store on Postgres, and the two-factor plugin on its own store | `src/server/auth.ts` | [Without Redis](https://noctcore.github.io/auth/build/without-redis/) |
| Every flow as a guarded procedure, with CSRF on each mutation | `src/server/router.ts` | [Use with tRPC](https://noctcore.github.io/auth/build/trpc/) |
| The fetch adapter, the client IP and the cache headers | `src/server/trpc-handler.ts` | [Use with tRPC](https://noctcore.github.io/auth/build/trpc/) |
| Content-Security-Policy and Referrer-Policy on every response | `src/server/security-headers.ts` | [Password reset](https://noctcore.github.io/auth/learn/password-reset/) |
| The client: CSRF header, mutations one per request, a refusal mapped to a sentence | `src/client/trpc.ts` | [Use with tRPC](https://noctcore.github.io/auth/build/trpc/) |
| An error message for every public code | `src/client/errors.ts` | [Enumeration](https://noctcore.github.io/auth/learn/enumeration/) |
| Verify an address by link on a click, never on load | `src/client/views/verify-email.ts` | [Email verification](https://noctcore.github.io/auth/learn/email-verification/) |
| Two-step sign-in: enroll by QR code, recovery codes, the challenge, and a step-up to turn it off | `src/client/views/account.ts` | [Two-factor](https://noctcore.github.io/auth/build/two-factor/) |
| A session revoked on another device, noticed in every tab | `src/client/app.ts` | [Sessions and expiry](https://noctcore.github.io/auth/learn/sessions-and-expiry/) |
| The cleanup job for expired rows | `src/server/cleanup.ts` | [The cleanup job](https://noctcore.github.io/auth/build/without-redis/#the-cleanup-job-and-its-index) |
| The flows and the attacks in a real browser | `e2e/attacks.spec.ts` | [Testing](https://noctcore.github.io/auth/security/testing/) |

## Walkthrough

1. `src/server/router.ts`: builds every procedure on `publicProcedure` or `protectedProcedure` from `createAuthMiddlewares`, and `tests/router.test.ts` runs `assertProceduresGuarded` and `assertNoSecretQueries` on the router. Stops: a procedure added without an access rule, or a secret sent as a query input, which tRPC puts in the URL where logs keep it ([Learn: CSRF](https://noctcore.github.io/auth/learn/csrf/)).
2. `src/server/trpc-handler.ts`: gives `createAuthContext` its own CSRF secret and the one allowed origin, and the client (`src/client/trpc.ts`) copies the `csrf` cookie into `x-csrf-token` on every mutation. Stops: a form on another site signing the user out or revoking their sessions with their cookies ([Learn: CSRF](https://noctcore.github.io/auth/learn/csrf/)).
3. `src/server/router.ts`: puts `freshAuth()` on the password change, the session revokes and two-step enrollment, and the client asks for the password in place on `fresh_auth_required` (`src/client/fresh-auth.ts`). Stops: someone at an unlocked, signed-in browser taking the account over ([Learn: Sessions and expiry](https://noctcore.github.io/auth/learn/sessions-and-expiry/)).
4. `src/server/auth.ts`: puts the verification and reset tokens in the URL fragment, and `src/client/fragment.ts` takes them out of the address bar as soon as the page reads them. Stops: a token leaking through an access log, browser history or a `Referer` header ([Learn: Password reset](https://noctcore.github.io/auth/learn/password-reset/)).
5. `src/client/views/verify-email.ts`: verifies an address only on the POST a button click sends, and `verifyEmailLink` is a mutation, so a GET is refused. Stops: a mail scanner or link preview verifying an address by opening the link ([Learn: Email verification](https://noctcore.github.io/auth/learn/email-verification/)).
6. `src/server/security-headers.ts`: sends a Content-Security-Policy with no inline script, and `Referrer-Policy: no-referrer`, on the page, its assets and the API. Stops: markup injected into the page reading a token, and the reset page's address leaking to another site ([Learn: Password reset](https://noctcore.github.io/auth/learn/password-reset/)).
7. `src/client/errors.ts`: maps each public code to one sentence, so `invalid_credentials` reads the same for an unknown address and a wrong password. Stops: the sign-in form telling an attacker who has an account ([Learn: Enumeration](https://noctcore.github.io/auth/learn/enumeration/)).
8. `src/server/auth.ts`: stores the TOTP secret encrypted with `TOTP_KEY` (`aesGcmCipher` from `@noctcore/auth/cipher`) in `PrismaTwoFactorStore`, and the plugin refuses a code used once. Ticking "Remember this device" writes the trusted-device cookie via `ctx.auth.setSession(session, { trustedDevice })` so the next sign-in on the same browser skips the challenge (never the password or a step-up). Turning it off, replacing the recovery codes and changing the password answer `second_factor_required` until a code goes through `twoFactorStepUp` (`src/client/fresh-auth.ts` asks for it in place). Stops: a copy of the database giving out working second factors, a code read over a shoulder being replayed, and a stolen password alone removing the second factor ([Learn: Second factors](https://noctcore.github.io/auth/learn/second-factors/)).
9. `src/client/app.ts`: checks the session on focus and every 30 seconds, and tells the other tabs over a `BroadcastChannel` when it ends. Stops: a tab that still looks signed in after the session was revoked from another device ([Learn: Sessions and expiry](https://noctcore.github.io/auth/learn/sessions-and-expiry/)).
10. `src/server/config.ts`: requires `TRUST_PROXY` in production and rejects a value that is not a whole number. Stops: a client choosing its own IP through `X-Forwarded-For` to dodge the per-IP limits ([Learn: Trust proxy and client IPs](https://noctcore.github.io/auth/learn/trust-proxy-and-client-ips/)).

## Make it yours

- Add procedures next to the existing ones in `src/server/router.ts`, on `publicProcedure` or `protectedProcedure`; `npm test` fails on one built on neither.
- Two-step sign-in needs a two-factor store of its own: here `PrismaTwoFactorStore` on four tables (`AuthTwoFactor`, `AuthRecoveryCodes`, `AuthTrustedDevice`, `AuthStepUp`). Drop the plugin and those models if you do not want it.
- What the kit leaves out:
  - OAuth sign-in: `src/client/errors.ts` already has a sentence for each OAuth code (`oauth_failed`, `oauth_link_required`, `oauth_account_in_use`, `oauth_reconnect_required`, `last_sign_in_method`, `email_unverified`), so adding a provider needs no new messages.
  - A real mailer: mail is printed to the server terminal.
  - Passkeys and magic links.
- Behind a CDN or reverse proxy, send the same Content-Security-Policy and `Referrer-Policy: no-referrer` there, or let the server's headers through unchanged; set `TRUST_PROXY` and `APP_ORIGIN` for your deployment.
- Run `npm run cleanup` from cron, or keep the job inside the server (`CLEANUP_EVERY_MINUTES`, 0 turns it off).
- Swap the mail printer (`src/server/mailer.ts`) for a real mailer, and add your own columns to the `User` model in `prisma/schema.prisma`.

## Tests and updating

- `npm test` runs the unit tests: the router checks, every flow through the fetch handler over in-memory stores, the HTTP server's headers and the settings.
- `npm run test:integration` creates the tables, runs the same flows on the Postgres stores and the cleanup job, downloads Chromium for Playwright, builds the client and runs the Playwright suite against the built server: the flows (`e2e/flows.spec.ts`) and the attacks (`e2e/attacks.spec.ts`), with a second origin on port 3201 for the cross-site form and a code-mode server on port 3202. It uses the database in `DATABASE_URL`, or the port `docker compose` publishes when it is unset.
- `npm run test:e2e` builds the client and runs the browser suite again once the tables and Chromium are there.

The kit depends on `@noctcore/*` through caret ranges (`^<version>`) of the version named in the header line above. To update, bump those ranges and the pinned dependencies in `package.json` together, then run `npm install` and `npm test`.

### Updating the schema

The `Auth*` models in `prisma/schema.prisma` are copies of the ones in `node_modules/@noctcore/auth-prisma/prisma/auth.prisma` (a stable path the package keeps). After you upgrade `@noctcore/auth-prisma`, copy the models you use again, replacing the old ones, and apply the change with `npm run db:push` (or your own migration command). Models of your own stay as they are. In the repository, `scripts/kit-schemas.test.ts` fails when a kit's copy differs from the shipped one.

### Inside the noctcore/auth repository

`bun run services:up` at the root starts the services. The examples share one database with the adapters' tests, so run this example's scripts through `bun scripts/run-example.ts trpc-prisma <script>` from the root (for example `bun scripts/run-example.ts trpc-prisma test:integration`), which gives it a Postgres schema of its own.
