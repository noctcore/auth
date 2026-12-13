# Example: NestJS with Drizzle and PostgreSQL

A NestJS JSON API on `@noctcore/auth-nestjs` and `@noctcore/auth-drizzle`, with PostgreSQL as its only service: every table the auth needs, sessions and rate-limit counters included, lives next to your own `users` table, and every route needs a session unless it says `@Public()`.

> Tested against @noctcore/auth 0.16.1 in CI. [Report a problem](https://github.com/noctcore/auth/issues/new?labels=area%3A+example)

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
| @nestjs/common | 12.6.3 |
| @nestjs/core | 12.6.3 |
| @nestjs/platform-express | 12.6.3 |
| @nestjs/testing | 12.6.3 |
| @noctcore/auth | ^0.16.1 |
| @noctcore/auth-drizzle | ^0.16.1 |
| @noctcore/auth-nestjs | ^0.16.1 |
| @node-rs/argon2 | 2.2.2 |
| drizzle-orm | 0.45.4 |
| pg | 8.23.1 |
| reflect-metadata | 0.2.2 |
| rxjs | 7.8.2 |
| supertest | 7.3.2 |
| tsx | 4.23.15 |
| typescript | 5.9.3 |
| vitest | 5.1.2 |
<!-- kit-stack:end -->

## Get it

```sh
npx degit noctcore/auth/examples/nestjs-drizzle my-app
cd my-app
```

The kit on `main` follows `main`, so it can use a change that is not released yet. For a copy that matches a release, add its release tag: `npx degit noctcore/auth/examples/nestjs-drizzle#v<version> my-app`. A tag copy works from v0.15.2 on.

## Run it in under 5 minutes

You need Node 22.12 or later, and Docker for PostgreSQL:

```sh
cp .env.example .env          # then set AUTH_SECRET and CSRF_SECRET: openssl rand -hex 32
docker compose up -d --wait   # PostgreSQL from docker-compose.yml, nothing else
npm install
npm run db:migrate            # applies drizzle/ to the public schema
npm start                     # http://localhost:3000
```

Bun works the same way (`bun install`, `bun run db:migrate`, `bun run start`). The `.devcontainer` folder opens the kit in a dev container with PostgreSQL next to it. Mail is printed to stdout. `TRUST_PROXY` is the number of reverse proxies in front of the app; with `NODE_ENV=production` the app refuses to start without it. GitHub sign-in is off until you set `GITHUB_CLIENT_ID` and `GITHUB_CLIENT_SECRET` (an OAuth app registered at GitHub with the callback URL `<APP_ORIGIN>/auth/oauth/github/callback`); until then its routes answer 404.

## What it shows

| Feature | File | Docs page |
| --- | --- | --- |
| The whole module: `AuthModule.forRootAsync` with the CSRF settings and the role mapping | `src/app.module.ts` | [Use with NestJS](https://noctcore.github.io/auth/build/nestjs/) |
| All four core stores on Drizzle and PostgreSQL, with a column map onto the app's own `users` table and its `role` column | `src/auth.ts` | [Drizzle stores](https://noctcore.github.io/auth/build/drizzle/) |
| The app's tables, the library's exported from the same schema file | `src/schema.ts` | [Drizzle stores](https://noctcore.github.io/auth/build/drizzle/) |
| One bounded pool, a `?schema=` in `DATABASE_URL` put on the search_path, and the migration runner | `src/db.ts` | [Drizzle stores](https://noctcore.github.io/auth/build/drizzle/) |
| The package's migrations copied as they ship, the app's own after them, in Drizzle's journal | `drizzle/meta/_journal.json` | [Drizzle stores](https://noctcore.github.io/auth/build/drizzle/#check-your-migrations) |
| Register, sign in, sign out, with `@Public()` marking the routes open without a session | `src/controllers.ts` | [Use with NestJS](https://noctcore.github.io/auth/build/nestjs/) |
| Email verification by a mailed code, and a new code on request | `src/controllers.ts` | [Email verification](https://noctcore.github.io/auth/learn/email-verification/) |
| A password reset by a mailed link | `src/controllers.ts` | [Password reset](https://noctcore.github.io/auth/learn/password-reset/) |
| The session list, signing another device out by its handle | `src/controllers.ts` | [Sessions and expiry](https://noctcore.github.io/auth/learn/sessions-and-expiry/) |
| Re-authentication and a password change behind a fresh proof (`@RequireFreshAuth()`) | `src/controllers.ts` | [Brute force and lockout](https://noctcore.github.io/auth/learn/brute-force-and-lockout/) |
| An admin route behind `@RequireRole('admin')` | `src/controllers.ts` | [Use with NestJS](https://noctcore.github.io/auth/build/nestjs/) |
| Sign-in through GitHub, and linking and unlinking GitHub on a signed-in account (`DrizzleProviderAccountStore`) | `src/oauth.controller.ts` | [Sign in with GitHub](https://noctcore.github.io/auth/build/github/) |
| The cleanup job for expired session and counter rows (`deleteExpiredAuthRows`) | `src/cleanup.ts` | [Drizzle stores](https://noctcore.github.io/auth/build/drizzle/#the-cleanup-job) |
| The CSRF check ahead of the body parsers (`csrfGate`) | `src/main.ts` | [Use with NestJS](https://noctcore.github.io/auth/build/nestjs/#csrf-before-the-body-parsers) |
| The end-to-end tests against PostgreSQL, GitHub as a local fixture | `tests/e2e.int.test.ts` | [Testing](https://noctcore.github.io/auth/security/testing/) |

### What this kit leaves out

- Two-factor, membership, invitations and API keys: `@noctcore/auth-drizzle` has no store for them (see "Where Drizzle stops" below).
- Email change, device-code login and captcha: the flows exist in the core and its plugins, and the guides show them; the kit keeps to the common small-app set.
- A front end. The routes answer JSON, and the mail links point at pages (`/reset-password`, `/sign-in`) a front end of yours provides.
- A real mailer: mail is printed to stdout.

## Walkthrough

1. `src/auth.ts`: builds the core with `argon2id()` as the password hasher, on the Drizzle user store whose column map names the password hash column, the one column the store reads only for a credential check. Stops: a leaked table of password hashes being cracked offline ([Learn: Passwords](https://noctcore.github.io/auth/learn/passwords/)).
2. `src/app.module.ts`: gives `AuthModule` a CSRF secret and the one allowed origin, which the adapter checks on every unsafe request, and `src/main.ts` mounts `csrfGate` so a refused request is answered before its body is read. Stops: another site making the user's browser send a request with the cookie attached ([Learn: CSRF](https://noctcore.github.io/auth/learn/csrf/)).
3. `src/controllers.ts`: answers a password reset request with the same body whether or not the address has an account, and `src/errors.ts` sends only `toPublicError`, so an unknown address and a wrong password answer alike. Stops: a list of addresses telling the attacker who has an account ([Learn: Enumeration](https://noctcore.github.io/auth/learn/enumeration/)).
4. `src/controllers.ts`: verifies the address with a code the signed-in user types, and resets a password with a single-use link whose token stays in the URL fragment. Stops: someone who never received the mail verifying the address or resetting the password ([Learn: Password reset](https://noctcore.github.io/auth/learn/password-reset/)).
5. `src/config.ts`: reads `TRUST_PROXY` with `trustedHopsFromEnv` and refuses to start in production without it. Stops: a client choosing its own IP through `X-Forwarded-For` to dodge the per-IP limits, which here are counters in PostgreSQL ([Learn: Trust proxy and client IPs](https://noctcore.github.io/auth/learn/trust-proxy-and-client-ips/)).
6. `src/controllers.ts`: lists sessions by their public `handle` and revokes by it, never by the store key (the SHA-256 in `auth_session.id`). Stops: a script or client log that reads the session list learning the store key of every session on the account ([Learn: Session handles](https://noctcore.github.io/auth/learn/sessions-and-expiry/#session-handles)).
7. `src/controllers.ts`: puts `@RequireFreshAuth()` on the password change, and `src/oauth.controller.ts` on linking and unlinking GitHub, with `reauthenticate` as the way to prove the password again. Stops: a stolen session cookie being used to change the password or attach the attacker's GitHub account ([Learn: Brute force and lockout](https://noctcore.github.io/auth/learn/brute-force-and-lockout/)).
8. `src/controllers.ts`: guards the admin controller with `@RequireRole('admin')`, with the role read from the `users.role` column on every request (`select` in `src/auth.ts`, `roles` in `src/app.module.ts`). Stops: a demoted user keeping admin rights in a session that is still alive ([Learn: Revocation races](https://noctcore.github.io/auth/learn/revocation-races/)).
9. `src/oauth.controller.ts`: finishes a GitHub sign-in only with the state cookie set when it started, finds the account by GitHub's user id, signs up only an address GitHub says is verified, and links to a password account by its address only when both sides are verified. Stops: an attacker's GitHub login finished in the victim's browser, or an account taken over through an address the attacker controls at the provider ([Learn: Account linking](https://noctcore.github.io/auth/learn/account-linking/)).

## Make it yours

- Add your routes to a controller and leave `@Public()` off them: a route is behind the session guard unless it says otherwise, and `tests/app.test.ts` pins the list of open routes so adding one shows in a diff.
- Add your own columns to `users` in `src/schema.ts` with a new migration in `drizzle/` (and its entry in `drizzle/meta/_journal.json`), then read them through `select` and `toUser` in `src/auth.ts`; `role` is the example. If you rename an auth column, change the column map in `src/auth.ts` and pass the new names to the migration check with `--user-columns`.
- Swap the mail printer (`MAILER` in `src/infra.module.ts`) for a real mailer, and point the reset URL in `src/auth.ts` at your reset page.
- Schedule `npm run db:cleanup` (cron, or your platform's scheduler), every 10 minutes to once a day.
- Set `TRUST_PROXY` to the number of proxies in front of the app.

### Where Drizzle stops

`@noctcore/auth-drizzle` ships the user, token, session, counter and provider account stores, and nothing for the other plugins. This kit stays on PostgreSQL alone, so it wires none of them:

- **Two-factor, membership and invitations** need a store of their own: `RedisTwoFactorStore`, `RedisMembershipStore` and `RedisInvitationStore` from `@noctcore/auth-redis` (which brings Redis back), the Prisma stores from `@noctcore/auth-prisma`, or your own store on your Drizzle tables, checked with the suites from `@noctcore/auth/testing` such as [`twoFactorStoreConformance`](https://noctcore.github.io/auth/build/store-adapter/).
- **API keys** have no Drizzle or Redis store: use `PrismaApiKeyStore`, or write an `ApiKeyStore` and run it through [`apiKeyStoreConformance`](https://noctcore.github.io/auth/build/api-keys/#the-store).
- The kit does not wire `RedisTwoFactorStore` behind a flag either: that would make Redis a second service, and the point of this kit is that PostgreSQL is the only one.

The [Drizzle stores](https://noctcore.github.io/auth/build/drizzle/#what-the-package-does-not-include) guide lists the same ways out, and [Writing a store adapter](https://noctcore.github.io/auth/build/store-adapter/) says what a store of your own must guarantee.

## Tests and updating

- `npm test` is the compile test: it boots the whole `AppModule` (no database needed), pins the list of routes open without a session, and calls every other route to check it answers 401.
- `npm run test:integration` migrates the database in `DATABASE_URL` and runs the app end to end against it: sign-up with email verification, sign-in, the session list and revoke, rotation, a role granted and taken away in the database, a password change behind a fresh proof, a password reset by its link, the cleanup job, and GitHub sign-up, sign-in, linking and unlinking against a local GitHub fixture.
- `npm run db:check` runs `auth-drizzle-check-migrations drizzle/ --user-table users`, which refuses a migration that would break or empty the library's tables or the user store's columns. The repository's CI runs it on every change to the kit; run it in yours before you migrate.

The kit depends on `@noctcore/*` through caret ranges (`^<version>`) of the version named in the header line above. To update, bump those ranges and the pinned dependencies in `package.json` together, then run `npm install` and `npm test`.

### Updating the schema

`drizzle/0000_auth_tables.sql` and `drizzle/0001_provider_accounts.sql` are copies of the files in `node_modules/@noctcore/auth-drizzle/migrations/` (a stable path the package keeps), and `drizzle/0002_users.sql` is the app's own. The journal tags `0000_auth_tables` and `0001_provider_accounts` point at copies of the package snapshots. `drizzle/meta/0002_snapshot.json` is this kit's snapshot of `users` after them, and it is not a package file. A later release of the package adds tables or columns in a new file. Copy that SQL as this kit's next number (a package `0002_….sql` becomes `drizzle/0003_….sql`, because `0002` is `users`), add it to `drizzle/meta/_journal.json` with a `when` later than every entry before it, and regenerate the snapshot with drizzle-kit (`schema` `src/schema.ts`, `out` `drizzle`). Do not copy the package snapshot over `drizzle/meta/0002_snapshot.json`: that file is this kit's `users` snapshot and does not know about `users`. Then run `npm run db:migrate`. Keep the `when` of an entry that already ran. Drizzle runs only the entries whose `when` is later than the last migration it recorded, so an earlier `when` is skipped without a word, a changed `when` on an old entry runs it again, and an edit to a file that already ran is never applied. In the repository, `scripts/kit-schemas.test.ts` fails when a kit's copy of a shipped SQL file differs, and when a snapshot differs for a journal tag that is one of the package's tags (matched by tag, at the kit's own index, so `0002_users` is not compared to a package file).

The migrations are applied by Drizzle's own migrator (`migrate` from `drizzle-orm/node-postgres/migrator`, in `src/db.ts`), so the kit needs no drizzle-kit to start. To generate the next migration, add drizzle-kit and a `drizzle.config.ts` whose `schema` is `src/schema.ts` and whose `out` is `drizzle`. `generate` writes only your change, because the snapshots are already there.

### Inside the noctcore/auth repository

`bun run services:up` at the root starts the services. The examples share one database with the adapters' tests, so run this example's scripts through `bun scripts/run-example.ts nestjs-drizzle <script>` from the root (for example `bun scripts/run-example.ts nestjs-drizzle test:integration`), which gives it a Postgres schema of its own: `src/db.ts` puts the URL's `schema` parameter on every connection's search_path, and Drizzle's migration table goes in the same schema.
