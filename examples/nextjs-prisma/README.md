# Example: Next.js App Router with Prisma and Redis

A Next.js 16 app on `@noctcore/auth-nextjs`: forms post to Server Actions wrapped by `nextAuth.action`, a Route Handler is wrapped by `nextAuth.route`, and the proxy only checks that a cookie is there.

> Tested against @noctcore/auth 0.15.1 in CI. [Report a problem](https://github.com/noctcore/auth/issues/new?labels=area%3A+example)

## Stack

<!-- kit-stack:start -->
| Package | Version |
| --- | --- |
| Node.js | >=22.12 |
| @noctcore/auth | ^0.15.1 |
| @noctcore/auth-nextjs | ^0.15.1 |
| @noctcore/auth-prisma | ^0.15.1 |
| @noctcore/auth-redis | ^0.15.1 |
| @node-rs/argon2 | 2.2.2 |
| @playwright/test | 1.65.2 |
| @prisma/adapter-pg | 7.10.1 |
| @prisma/client | 7.10.1 |
| ioredis | 6.1.0 |
| next | 16.5.0 |
| pg | 8.23.1 |
| prisma | 7.10.1 |
| react | 19.3.1 |
| react-dom | 19.3.1 |
| tsx | 4.23.15 |
| typescript | 5.9.3 |
| vitest | 5.1.2 |
<!-- kit-stack:end -->

## Get it

```sh
npx degit noctcore/auth/examples/nextjs-prisma my-app
cd my-app
```

The kit on `main` follows `main`, so it can use a change that is not released yet. For a copy that matches a release, add its release tag: `npx degit noctcore/auth/examples/nextjs-prisma#v<version> my-app`. A tag copy works from the first release after 0.15.0: 0.15.0 and earlier tags hold examples that only run inside the repository.

## Run it in under 5 minutes

You need Node 22.12 or later, and Docker for the services:

```sh
cp .env.example .env          # then set AUTH_SECRET and CSRF_SECRET: openssl rand -hex 32
docker compose up -d --wait   # Redis and PostgreSQL from docker-compose.yml
npm install                   # also generates the Prisma client
npm run db:push               # creates the tables in the public schema
npm run dev                   # http://localhost:3100
```

Bun works the same way (`bun install`, `bun run db:push`, `bun run dev`). The `.devcontainer` folder opens the kit in a dev container with the services next to it.

`SECURE_COOKIES=false` (set in `.env.example`) is for plain HTTP on localhost only: in production the cookies are `__Host-` prefixed and need HTTPS. `next build` needs the two secrets too, since the actions are wrapped when their modules load. Mail is printed to stdout. `TRUST_PROXY` is the number of reverse proxies in front of Next.js that append to `X-Forwarded-For`; with `NODE_ENV=production` the app refuses to start without it (unless `APP_ENV=test`, which the end-to-end suite sets). `APP_ORIGIN` (default `http://localhost:3100`) is the one origin allowed to post.

## What it shows

| Feature | File | Docs page |
| --- | --- | --- |
| The core on Prisma and Redis, and the adapter on top (`createNextAuth`) | `src/lib/auth.ts` | [Use with Next.js](https://noctcore.github.io/auth/build/nextjs/) |
| Register and sign in through Server Actions | `src/app/login/actions.ts` | [Use with Next.js](https://noctcore.github.io/auth/build/nextjs/) |
| The account page: the session list and signing another device out | `src/app/account/actions.ts` | [Sessions and expiry](https://noctcore.github.io/auth/learn/sessions-and-expiry/) |
| A password reset through a mailed link | `src/app/reset/actions.ts` | [Password reset](https://noctcore.github.io/auth/learn/password-reset/) |
| A Route Handler wrapped by `nextAuth.route` | `src/app/api/me/route.ts` | [Use with Next.js](https://noctcore.github.io/auth/build/nextjs/) |
| The presence-only proxy: a redirect and the CSRF cookie, never the check | `src/proxy.ts` | [Use with Next.js](https://noctcore.github.io/auth/build/nextjs/) |
| The flows and the adapter's attacks in a real browser | `e2e/flows.spec.ts` | [Testing](https://noctcore.github.io/auth/security/testing/) |

## Walkthrough

1. `src/lib/auth.ts`: builds the core with `argon2id()` as the password hasher. Stops: a leaked table of password hashes being cracked offline ([Learn: Passwords](https://noctcore.github.io/auth/learn/passwords/)).
2. `src/lib/auth.ts`: gives `createNextAuth` a CSRF secret and the one allowed origin, which every wrapped action checks before it reads the session or runs. Stops: another site posting to a Server Action with the user's cookies ([Learn: CSRF](https://noctcore.github.io/auth/learn/csrf/)).
3. `src/app/login/actions.ts`: wraps even sign-in in `nextAuth.action` with `session: 'optional'`, so the CSRF check runs for a caller with no session too. Stops: login CSRF, a form on another site signing the victim in to the attacker's account ([Learn: CSRF](https://noctcore.github.io/auth/learn/csrf/)).
4. `src/app/account/page.tsx`: validates the session through the core with `nextAuth.requireSession()` on every request, whether or not `src/proxy.ts` (a presence-only redirect) ran. Stops: a forged cookie that passes the proxy's presence check reaching protected data ([Learn: Sessions and expiry](https://noctcore.github.io/auth/learn/sessions-and-expiry/)).
5. `src/app/api/me/route.ts`: wraps the Route Handler in `nextAuth.route`, which validates the session on every request and marks the response private, no-store. Stops: one user's answer being served to another by a cache ([Learn: Caches in front of the app](https://noctcore.github.io/auth/learn/trust-proxy-and-client-ips/#caches-in-front-of-the-app)).
6. `src/app/account/actions.ts`: revokes another device by its public handle and returns only a message, so the store key stays on the server. Stops: a session token or store key leaking out of what a Server Action returns ([Learn: Why tokens are hashed](https://noctcore.github.io/auth/learn/why-tokens-are-hashed/)).
7. `src/app/reset/actions.ts`: answers a reset request the same way for an unknown address. Stops: a reset form telling the attacker who has an account ([Learn: Enumeration](https://noctcore.github.io/auth/learn/enumeration/)).
8. `src/lib/auth.ts`: builds the reset link with the token in the URL fragment (`urls.resetPassword`), which the browser never sends to a server or a log; `src/app/reset-password/token-from-fragment.tsx` reads it in the browser. Stops: a reset token leaking through an access log or a `Referer` header ([Learn: Password reset](https://noctcore.github.io/auth/learn/password-reset/)).
9. `src/lib/config.ts`: requires `TRUST_PROXY` in production (except when `APP_ENV` is `test`, which the end-to-end suite sets) and rejects a value that is not a whole number. Stops: a client choosing its own IP through `X-Forwarded-For` to dodge the per-IP limits ([Learn: Trust proxy and client IPs](https://noctcore.github.io/auth/learn/trust-proxy-and-client-ips/)).

## Make it yours

- Put your pages and actions next to the existing ones and wrap each action in `nextAuth.action` and each Route Handler in `nextAuth.route`; add `/account`-style paths to `protect` in `src/proxy.ts` only as a convenience redirect.
- Add your own columns to the user model in `prisma/schema.prisma` and map them in `prismaStores` (`src/lib/auth.ts`); `role` is the example.
- Swap the mail printer (`src/lib/mailer.ts`) for a real mailer.
- Set `TRUST_PROXY` and `APP_ORIGIN` for your deployment.

## Tests and updating

- `npm test` runs the unit tests.
- `npm run test:integration` creates the tables, downloads Chromium for Playwright, builds the app with `next build` and runs the Playwright suite against `next start`: the flows above (`e2e/flows.spec.ts`) and the adapter's attacks A123 to A126 in a real browser (`e2e/attacks.spec.ts`), with a second origin on port 3101 for the cross-origin Server Action. It uses the services in `DATABASE_URL` and `REDIS_URL`, or the ports `docker compose` publishes when they are unset.
- `npm run test:e2e` runs the suite again once the tables and Chromium are there.

The kit depends on `@noctcore/*` through caret ranges (`^<version>`) of the version named in the header line above. To update, bump those ranges and the pinned dependencies in `package.json` together, then run `npm install` and `npm test`.

### Updating the schema

The `AuthToken` model in `prisma/schema.prisma` is a copy of the one in `node_modules/@noctcore/auth-prisma/prisma/auth.prisma` (a stable path the package keeps). After you upgrade `@noctcore/auth-prisma`, copy the models you use again, replacing the old ones, and apply the change with `npm run db:push` (or your own migration command). Models of your own stay as they are. In the repository, `scripts/kit-schemas.test.ts` fails when a kit's copy differs from the shipped one.

### Inside the noctcore/auth repository

`bun run services:up` at the root starts the services. The examples share one database with the adapters' tests, so run this example's scripts through `bun scripts/run-example.ts nextjs <script>` from the root (for example `bun scripts/run-example.ts nextjs test:integration`), which gives it a Postgres schema of its own.
