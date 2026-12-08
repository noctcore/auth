# Example: NestJS with Prisma and Redis

The same JSON API as [the node:http kit](https://github.com/noctcore/auth/tree/main/examples/basic), on NestJS with `@noctcore/auth-nestjs`: every route needs a session unless it says `@Public()`.

> Tested against @noctcore/auth 0.15.0 in CI. [Report a problem](https://github.com/noctcore/auth/issues/new?labels=area%3A+example)

## Stack

<!-- kit-stack:start -->
| Package | Version |
| --- | --- |
| Node.js | >=22.12 |
| @nestjs/common | 12.6.3 |
| @nestjs/core | 12.6.3 |
| @nestjs/platform-express | 12.6.3 |
| @nestjs/testing | 12.6.3 |
| @noctcore/auth | ^0.15.0 |
| @noctcore/auth-nestjs | ^0.15.0 |
| @noctcore/auth-prisma | ^0.15.0 |
| @noctcore/auth-redis | ^0.15.0 |
| @node-rs/argon2 | 2.2.2 |
| @prisma/adapter-pg | 7.10.1 |
| @prisma/client | 7.10.1 |
| ioredis | 6.1.0 |
| pg | 8.23.1 |
| prisma | 7.10.1 |
| reflect-metadata | 0.2.2 |
| rxjs | 7.8.2 |
| supertest | 7.3.2 |
| tsx | 4.23.15 |
| typescript | 5.9.3 |
| vitest | 5.1.2 |
<!-- kit-stack:end -->

## Get it

```sh
npx degit noctcore/auth/examples/nestjs my-app
cd my-app
```

The kit on `main` follows `main`, so it can use a change that is not released yet. For a copy that matches a release, add its release tag: `npx degit noctcore/auth/examples/nestjs#v<version> my-app`. A tag copy works from the first release after 0.15.0: 0.15.0 and earlier tags hold examples that only run inside the repository.

## Run it in under 5 minutes

You need Node 22.12 or later, and Docker for the services:

```sh
cp .env.example .env          # then set AUTH_SECRET and CSRF_SECRET: openssl rand -hex 32
docker compose up -d --wait   # Redis and PostgreSQL from docker-compose.yml
npm install                   # also generates the Prisma client
npm run db:push               # creates the tables in the public schema
npm start                     # http://localhost:3000
```

Bun works the same way (`bun install`, `bun run db:push`, `bun run start`). The `.devcontainer` folder opens the kit in a dev container with the services next to it. Mail is printed to stdout. `TRUST_PROXY` is the number of reverse proxies in front of the app; with `NODE_ENV=production` the app refuses to start without it.

## What it shows

| Feature | File | Docs page |
| --- | --- | --- |
| The whole module: `AuthModule.forRootAsync` with the CSRF settings and the role mapping | `src/app.module.ts` | [Use with NestJS](https://noctcore.github.io/auth/build/nestjs/) |
| The core on Prisma (users, tokens) and Redis (sessions, counters) with Argon2id | `src/auth.ts` | [Getting started](https://noctcore.github.io/auth/start/getting-started/) |
| Register, sign in, sign out, with `@Public()` marking the routes open without a session | `src/controllers.ts` | [Use with NestJS](https://noctcore.github.io/auth/build/nestjs/) |
| The session list, signing another device out by its handle | `src/controllers.ts` | [Sessions and expiry](https://noctcore.github.io/auth/learn/sessions-and-expiry/) |
| Re-authentication and a password change behind a fresh proof (`@RequireFreshAuth()`) | `src/controllers.ts` | [Brute force and lockout](https://noctcore.github.io/auth/learn/brute-force-and-lockout/) |
| An admin route behind `@RequireRole('admin')` | `src/controllers.ts` | [Use with NestJS](https://noctcore.github.io/auth/build/nestjs/) |
| The end-to-end test against real services | `tests/e2e.int.test.ts` | [Testing](https://noctcore.github.io/auth/security/testing/) |

## Walkthrough

1. `src/auth.ts`: builds the core with `argon2id()` as the password hasher. Stops: a leaked table of password hashes being cracked offline ([Learn: Passwords](https://noctcore.github.io/auth/learn/passwords/)).
2. `src/app.module.ts`: gives `AuthModule` a CSRF secret and the one allowed origin, which the adapter's middleware checks on every unsafe request. Stops: another site making the user's browser send a request with the cookie attached ([Learn: CSRF](https://noctcore.github.io/auth/learn/csrf/)).
3. `src/errors.ts`: turns every failure into `toPublicError` before it goes over the wire, so an unknown address and a wrong password answer alike. Stops: a list of addresses telling the attacker who has an account ([Learn: Enumeration](https://noctcore.github.io/auth/learn/enumeration/)).
4. `src/config.ts`: reads `TRUST_PROXY` with `trustedHopsFromEnv` and refuses to start in production without it. Stops: a client choosing its own IP through `X-Forwarded-For` to dodge the per-IP limits ([Learn: Trust proxy and client IPs](https://noctcore.github.io/auth/learn/trust-proxy-and-client-ips/)).
5. `src/controllers.ts`: lists sessions by their public `handle` and revokes by it, never by the store key. Stops: a script or client log that reads the session list learning the store key of every session on the account ([Learn: Session handles](https://noctcore.github.io/auth/learn/sessions-and-expiry/#session-handles)).
6. `src/controllers.ts`: puts `@RequireFreshAuth()` on the password change and gives `reauthenticate` as the way to prove the password again. Stops: a stolen session cookie being used to guess the password or change it ([Learn: Brute force and lockout](https://noctcore.github.io/auth/learn/brute-force-and-lockout/)).
7. `src/controllers.ts`: guards the admin controller with `@RequireRole('admin')`, with roles mapped from the user row on every request (`roles` in `src/app.module.ts`). Stops: a demoted user keeping admin rights in a session that is still alive ([Learn: Revocation races](https://noctcore.github.io/auth/learn/revocation-races/)).

## Make it yours

- Add your routes to a controller and leave `@Public()` off them: a route is behind the session guard unless it says otherwise, and `tests/app.test.ts` pins the list of open routes so adding one shows in a diff.
- Add your own columns to the user model in `prisma/schema.prisma` and map them in `prismaStores` (`src/auth.ts`); `role` is the example.
- Swap the mail printer (`MAILER` in `src/infra.module.ts`) for a real mailer.
- Set `TRUST_PROXY` to the number of proxies in front of the app.

## Tests and updating

- `npm test` is the compile test: it boots the whole `AppModule` (no services needed), pins the list of routes open without a session, and calls every other route to check it answers 401.
- `npm run test:integration` runs the app end to end against the services in `DATABASE_URL` and `REDIS_URL`: sign-in, rotation, a role granted and taken away in the database, a password change behind a fresh proof.

The kit depends on `@noctcore/*` through caret ranges (`^<version>`) of the version named in the header line above. To update, bump those ranges and the pinned dependencies in `package.json` together, then run `npm install` and `npm test`.

### Updating the schema

The `AuthToken` model in `prisma/schema.prisma` is a copy of the one in `node_modules/@noctcore/auth-prisma/prisma/auth.prisma` (a stable path the package keeps). After you upgrade `@noctcore/auth-prisma`, copy the models you use again, replacing the old ones, and apply the change with `npm run db:push` (or your own migration command). Models of your own stay as they are. In the repository, `scripts/kit-schemas.test.ts` fails when a kit's copy differs from the shipped one.

### Inside the noctcore/auth repository

`bun run services:up` at the root starts the services. The examples share one database with the adapters' tests, so run this example's scripts through `bun scripts/run-example.ts nestjs <script>` from the root (for example `bun scripts/run-example.ts nestjs test:integration`), which gives it a Postgres schema of its own.
