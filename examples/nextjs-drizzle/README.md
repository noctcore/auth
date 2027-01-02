# Example: Next.js App Router with Drizzle and PostgreSQL

A Next.js 16 app on `@noctcore/auth-nextjs` and `@noctcore/auth-drizzle`, with PostgreSQL as its only service: forms post to Server Actions wrapped by `nextAuth.action`, sessions and rate-limit counters live in PostgreSQL next to your own `users` table, and GitHub sign-in links through the Drizzle provider account store.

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
| @fontsource-variable/manrope | 5.3.0 |
| @fontsource/dm-mono | 5.3.0 |
| @noctcore/auth | ^0.20.0 |
| @noctcore/auth-drizzle | ^0.20.0 |
| @noctcore/auth-nextjs | ^0.20.0 |
| @node-rs/argon2 | 2.2.2 |
| @playwright/test | 1.66.0 |
| drizzle-orm | 0.45.4 |
| next | 16.5.0 |
| pg | 8.23.1 |
| react | 19.3.1 |
| react-dom | 19.3.1 |
| tsx | 4.23.16 |
| typescript | 5.9.3 |
| vitest | 5.1.2 |
<!-- kit-stack:end -->

## Get it

```sh
npx degit noctcore/auth/examples/nextjs-drizzle my-app
cd my-app
```

The kit on `main` follows `main`, so it can use a change that is not released yet. For a copy that matches a release, add its release tag: `npx degit noctcore/auth/examples/nextjs-drizzle#v<version> my-app`. A tag copy works from v0.15.2 on.

## Run it in under 5 minutes

You need Node 22.12 or later, and Docker for PostgreSQL:

```sh
cp .env.example .env          # then set AUTH_SECRET and CSRF_SECRET: openssl rand -hex 32
docker compose up -d --wait   # PostgreSQL from docker-compose.yml, nothing else
npm install
npm run db:migrate            # applies drizzle/ to the public schema
npm run dev                   # http://localhost:3300
```

Bun works the same way (`bun install`, `bun run db:migrate`, `bun run dev`). The `.devcontainer` folder opens the kit in a dev container with PostgreSQL next to it.

`SECURE_COOKIES=false` (set in `.env.example`) is for plain HTTP on localhost only: in production the cookies are `__Host-` prefixed and need HTTPS. `next build` needs the two secrets too, since the actions are wrapped when their modules load. Mail is not sent: under `npm run dev` the server terminal prints each mail's link (the verification link after sign-up, the reset link), labelled dev only; `next start` prints only the mail's type and address, since a link holds a live token. Set `MAIL_OUTBOX` to a file path to get every mail as JSON lines instead. `TRUST_PROXY` is the number of reverse proxies in front of Next.js that append to `X-Forwarded-For`; with `NODE_ENV=production` the app refuses to start without it (unless `APP_ENV=test`, which the end-to-end suite sets). `APP_ORIGIN` (default `http://localhost:3300`) is the one origin allowed to post. GitHub sign-in is off until you set `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` (an OAuth app registered at GitHub with the callback URL `<APP_ORIGIN>/auth/oauth/github/callback`); until then its routes answer 404 and the pages show no GitHub button.

## What it shows

| Feature | File | Docs page |
| --- | --- | --- |
| The core on Drizzle and PostgreSQL, the GitHub plugin, and the adapter on top (`createNextAuth`) | `src/lib/auth.ts` | [Use with Next.js](https://noctcore.github.io/auth/build/nextjs/) |
| The Drizzle stores with a column map onto the app's own `users` table and its `role` column | `src/lib/auth.ts` | [Drizzle stores](https://noctcore.github.io/auth/build/drizzle/) |
| The app's tables, the library's exported from the same schema file | `src/lib/schema.ts` | [Drizzle stores](https://noctcore.github.io/auth/build/drizzle/) |
| One bounded pool, a `?schema=` in `DATABASE_URL` put on the search_path, and the migration runner | `src/lib/db.ts` | [Drizzle stores](https://noctcore.github.io/auth/build/drizzle/) |
| The package's migrations copied as they ship, the app's own after them, in Drizzle's journal | `drizzle/meta/_journal.json` | [Drizzle stores](https://noctcore.github.io/auth/build/drizzle/#check-your-migrations) |
| Sign-up through a Server Action, with the verification link mailed | `src/app/register/actions.ts` | [Use with Next.js](https://noctcore.github.io/auth/build/nextjs/) |
| Sign-in through a Server Action wrapped with `session: 'optional'` | `src/app/login/actions.ts` | [Use with Next.js](https://noctcore.github.io/auth/build/nextjs/) |
| Email verification by a mailed link, confirmed only by a button press | `src/app/verify-email/actions.ts` | [Email verification](https://noctcore.github.io/auth/learn/email-verification/) |
| A password reset by a mailed link, the token in the URL fragment | `src/app/reset-password/actions.ts` | [Password reset](https://noctcore.github.io/auth/learn/password-reset/) |
| The account page: sign-out, the session list, signing another device out, a fresh password proof | `src/app/account/actions.ts` | [Sessions and expiry](https://noctcore.github.io/auth/learn/sessions-and-expiry/) |
| Sign-in through GitHub (`DrizzleProviderAccountStore`) | `src/app/auth/oauth/[provider]/callback/route.ts` | [Sign in with GitHub](https://noctcore.github.io/auth/build/github/) |
| Linking and unlinking GitHub on a signed-in account, behind a fresh proof | `src/app/account/actions.ts` | [Account linking](https://noctcore.github.io/auth/learn/account-linking/) |
| A Route Handler wrapped by `nextAuth.route` | `src/app/api/me/route.ts` | [Use with Next.js](https://noctcore.github.io/auth/build/nextjs/) |
| The presence-only proxy, plus a nonce Content-Security-Policy per request | `src/proxy.ts` | [Use with Next.js](https://noctcore.github.io/auth/build/nextjs/) |
| The cleanup job for expired session and counter rows (`deleteExpiredAuthRows`) | `src/lib/cleanup.ts` | [Drizzle stores](https://noctcore.github.io/auth/build/drizzle/#the-cleanup-job) |
| The flows, GitHub against a local stand-in, and the adapter's attacks in a real browser | `e2e/oauth.spec.ts` | [Testing](https://noctcore.github.io/auth/security/testing/) |

### What this kit leaves out

- Two-factor, membership, invitations and API keys: `@noctcore/auth-drizzle` has no store for them (see "Where Drizzle stops" below).
- Email change, a password change, device-code login and captcha: the flows exist in the core and its plugins, and the guides show them; the kit keeps to the common small-app set.
- An admin area: `role` is read on every request and handed to `createNextAuth`, but no page checks it.
- A real mailer: `src/lib/mailer.ts` prints the link under `next dev` or writes `MAIL_OUTBOX`.

## Walkthrough

1. `src/lib/auth.ts`: builds the core with `argon2id()` as the password hasher, on the Drizzle user store whose column map names the password hash column, the one column the store reads only for a credential check. Stops: a leaked table of password hashes being cracked offline ([Learn: Passwords](https://noctcore.github.io/auth/learn/passwords/)).
2. `src/lib/auth.ts`: gives `createNextAuth` a CSRF secret and the one allowed origin, which every wrapped action checks before it reads the session or runs; `src/app/login/actions.ts` wraps even sign-in with `session: 'optional'`. Stops: another site posting to a Server Action with the user's cookies, and login CSRF ([Learn: CSRF](https://noctcore.github.io/auth/learn/csrf/)).
3. `src/app/account/page.tsx`: validates the session through the core with `nextAuth.requireSession()` on every request, whether or not `src/proxy.ts` (a presence-only redirect) ran. Stops: a forged cookie that passes the proxy's presence check reaching the account ([Learn: Sessions and expiry](https://noctcore.github.io/auth/learn/sessions-and-expiry/)).
4. `src/app/forgot-password/actions.ts`: answers a reset request with the same sentence whether or not the address has an account, and `src/lib/messages.ts` gives a wrong password the sentence an unknown address gets. Stops: the forms telling the attacker who has an account ([Learn: Enumeration](https://noctcore.github.io/auth/learn/enumeration/)).
5. `src/lib/auth.ts`: puts the reset and verification tokens in the URL fragment (`urls`), which the browser never sends to a server or a log; `src/app/ui/fragment-token.ts` reads it and clears it from the address bar, and `src/app/verify-email/verify-form.tsx` confirms only when the button is pressed. Stops: a token leaking through an access log or a `Referer`, and a mail scanner that opens links confirming an address ([Learn: Password reset](https://noctcore.github.io/auth/learn/password-reset/)).
6. `src/app/account/actions.ts`: revokes another device by its public handle and returns only a message, so the store key (the SHA-256 in `auth_session.id`) stays on the server. Stops: a session token or store key leaking out of what a Server Action returns ([Learn: Why tokens are hashed](https://noctcore.github.io/auth/learn/why-tokens-are-hashed/)).
7. `src/app/account/actions.ts`: wraps linking and unlinking GitHub with `freshAuth: true`, with `reauthenticate` as the way to prove the password again. Stops: a stolen session cookie being used to attach the attacker's GitHub account ([Learn: Brute force and lockout](https://noctcore.github.io/auth/learn/brute-force-and-lockout/)).
8. `src/app/auth/oauth/[provider]/callback/route.ts`: finishes a GitHub sign-in only with the state cookie set when it started, finds the account by GitHub's user id, signs up only an address GitHub says is verified, and never signs in to a password account through an unlinked GitHub that shares its address; the plugin links GitHub only to an account whose own address is confirmed. Stops: an attacker's GitHub login finished in the victim's browser, or an account taken over through an address the attacker controls at the provider ([Learn: Account linking](https://noctcore.github.io/auth/learn/account-linking/)).
9. `src/lib/config.ts`: requires `TRUST_PROXY` in production (except when `APP_ENV` is `test`, which the end-to-end suite sets) and rejects a value that is not a whole number. Stops: a client choosing its own IP through `X-Forwarded-For` to dodge the per-IP limits, which here are counters in PostgreSQL ([Learn: Trust proxy and client IPs](https://noctcore.github.io/auth/learn/trust-proxy-and-client-ips/)).

## Make it yours

- Put your pages and actions next to the existing ones and wrap each action in `nextAuth.action` and each Route Handler in `nextAuth.route`; add `/account`-style paths to `protect` in `src/proxy.ts` only as a convenience redirect.
- Add your own columns to `users` in `src/lib/schema.ts` with a new migration in `drizzle/` (and its entry in `drizzle/meta/_journal.json`), then read them through `select` and `toUser` in `src/lib/auth.ts`; `role` is the example. If you rename an auth column, change the column map in `src/lib/auth.ts` and pass the new names to the migration check with `--user-columns`.
- Swap the mail printer (`src/lib/mailer.ts`) for a real mailer.
- Schedule `npm run db:cleanup` (cron, or your platform's scheduler), every 10 minutes to once a day.
- Set `TRUST_PROXY` and `APP_ORIGIN` for your deployment, and register the GitHub OAuth app on your real origin.
- The policy in `src/lib/security-headers.ts` allows only the app's own origin; add the hosts of any script, image or font you load from elsewhere.

### Where Drizzle stops

`@noctcore/auth-drizzle` ships the user, token, session, counter and provider account stores, and nothing for the other plugins. This kit stays on PostgreSQL alone, so it wires none of them:

- **Two-factor, membership and invitations** need a store of their own: `RedisTwoFactorStore`, `RedisMembershipStore` and `RedisInvitationStore` from `@noctcore/auth-redis` (which brings Redis back), the Prisma stores from `@noctcore/auth-prisma`, or your own store on your Drizzle tables, checked with the suites from `@noctcore/auth/testing` such as [`twoFactorStoreConformance`](https://noctcore.github.io/auth/build/store-adapter/).
- **API keys** have no Drizzle or Redis store: use `PrismaApiKeyStore`, or write an `ApiKeyStore` and run it through [`apiKeyStoreConformance`](https://noctcore.github.io/auth/build/api-keys/#the-store).
- The kit does not wire Redis behind a flag either: that would make Redis a second service, and the point of this kit is that PostgreSQL is the only one.

The [Drizzle stores](https://noctcore.github.io/auth/build/drizzle/#what-the-package-does-not-include) guide lists the same ways out, and [Writing a store adapter](https://noctcore.github.io/auth/build/store-adapter/) says what a store of your own must guarantee.

## Tests and updating

- `npm test` runs the unit tests: the config rules, the security headers, the database URL handling, and GitHub's routes answering 404 while it has no credentials.
- `npm run test:integration` migrates the database in `DATABASE_URL`, downloads Chromium for Playwright, builds the app with `next build` and runs the Playwright suite against `next start`: the flows (`e2e/flows.spec.ts`), GitHub sign-up, sign-in, linking and unlinking against a GitHub stand-in served by the test process (`e2e/oauth.spec.ts`), and the adapter's attacks A123 to A126 plus the headers (`e2e/attacks.spec.ts`), with a second origin on port 3301 for the cross-origin Server Action. The app talks to the stand-in only with `APP_ENV=test` and `E2E_GITHUB_ORIGIN` on localhost (`src/lib/config.ts`): `src/lib/auth.ts` gives it to `github()` as `baseUrl` and `apiUrl`, and the app sends the browser to the stand-in's authorize page, so accounts the suite makes store its address as their issuer. Do not set `APP_ENV=test` in production: it also lifts the `TRUST_PROXY` requirement and is the only thing that lets `E2E_GITHUB_ORIGIN` through, so the guard against the stand-in is off.
- `npm run test:e2e` runs the suite again once the tables and Chromium are there.
- `npm run db:check` runs `auth-drizzle-check-migrations drizzle/ --user-table users`, which refuses a migration that would break or empty the library's tables or the user store's columns. The repository's CI runs it on every change to the kit; run it in yours before you migrate.

The kit depends on `@noctcore/*` through caret ranges (`^<version>`) of the version named in the header line above. To update, bump those ranges and the pinned dependencies in `package.json` together, then run `npm install` and `npm test`.

### Updating the schema

`drizzle/0000_auth_tables.sql` and `drizzle/0001_provider_accounts.sql` are copies of the files in `node_modules/@noctcore/auth-drizzle/migrations/` (a stable path the package keeps), and `drizzle/0002_users.sql` is the app's own. The journal tags `0000_auth_tables` and `0001_provider_accounts` point at copies of the package snapshots. `drizzle/meta/0002_snapshot.json` is this kit's snapshot of `users` after them, and it is not a package file. A later release of the package adds tables or columns in a new file. Export the new table from `src/lib/schema.ts`, then run `drizzle-kit generate` (`schema` `src/lib/schema.ts`, `out` `drizzle`). Keep the snapshot and the journal entry generate wrote. Replace the generated SQL body with the package file's exact bytes. Do not copy the package snapshot over `drizzle/meta/0002_snapshot.json`: the package snapshot does not know about `users`. Then run `npm run db:migrate`. Keep the `when` of an entry that already ran. Drizzle runs only the entries whose `when` is later than the last migration it recorded, so an earlier `when` is skipped without a word, a changed `when` on an old entry runs it again, and an edit to a file that already ran is never applied. In the repository, `scripts/kit-schemas.test.ts` fails when a shipped SQL file is neither present under its shipped name nor copied byte for byte under another journal tag, and when a snapshot differs for a package tag the kit journal kept (a renumbered tag is not that snapshot).

The migrations are applied by Drizzle's own migrator (`migrate` from `drizzle-orm/node-postgres/migrator`, in `src/lib/db.ts`), so the kit needs no drizzle-kit to start. To generate the next migration, add drizzle-kit and a `drizzle.config.ts` whose `schema` is `src/lib/schema.ts` and whose `out` is `drizzle`. `generate` writes only your change, because the snapshots are already there.

### Inside the noctcore/auth repository

`bun run services:up` at the root starts the services. The examples share one database with the adapters' tests, so run this example's scripts through `bun scripts/run-example.ts nextjs-drizzle <script>` from the root (for example `bun scripts/run-example.ts nextjs-drizzle test:integration`), which gives it a Postgres schema of its own: `src/lib/db.ts` puts the URL's `schema` parameter on every connection's search_path, and Drizzle's migration table goes in the same schema.
