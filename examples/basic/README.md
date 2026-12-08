# Example: node:http with Prisma and Redis

A small JSON API on `@noctcore/auth` with no framework: register, sign in, verify the address, sessions, organisation members, provider sign-in and a CLI login, all visible in `src/app.ts`.

> Tested against @noctcore/auth 0.15.1 in CI. [Report a problem](https://github.com/noctcore/auth/issues/new?labels=area%3A+example)

## Stack

<!-- kit-stack:start -->
| Package | Version |
| --- | --- |
| Node.js | >=22.12 |
| @noctcore/auth | ^0.15.1 |
| @noctcore/auth-prisma | ^0.15.1 |
| @noctcore/auth-redis | ^0.15.1 |
| @node-rs/argon2 | 2.2.2 |
| @prisma/adapter-pg | 7.10.1 |
| @prisma/client | 7.10.1 |
| ioredis | 6.1.0 |
| pg | 8.23.1 |
| prisma | 7.10.1 |
| tsx | 4.23.15 |
| typescript | 5.9.3 |
| vitest | 5.1.2 |
<!-- kit-stack:end -->

## Get it

```sh
npx degit noctcore/auth/examples/basic my-app
cd my-app
```

The kit on `main` follows `main`, so it can use a change that is not released yet. For a copy that matches a release, add its release tag: `npx degit noctcore/auth/examples/basic#v<version> my-app`. A tag copy works from the first release after 0.15.0: 0.15.0 and earlier tags hold examples that only run inside the repository.

## Run it in under 5 minutes

You need Node 22.12 or later, and Docker for the services:

```sh
cp .env.example .env          # then set AUTH_SECRET and CSRF_SECRET: openssl rand -hex 32
docker compose up -d --wait   # Redis and PostgreSQL from docker-compose.yml
npm install                   # also generates the Prisma client
npm run db:push               # creates the tables in the public schema
npm start                     # http://localhost:3000
```

Bun works the same way (`bun install`, `bun run db:push`, `bun run start`). The `.devcontainer` folder opens the kit in a dev container with the services next to it. Mail is printed to stdout.

## What it shows

| Feature | File | Docs page |
| --- | --- | --- |
| Register, sign in, verify the address, read the account, sign out | `src/app.ts` | [A Node server](https://noctcore.github.io/auth/build/node-server/) |
| Argon2id hashing, Prisma stores for users and tokens, Redis stores for sessions and counters | `src/app.ts` | [Getting started](https://noctcore.github.io/auth/start/getting-started/) |
| CSRF protection on every unsafe request | `src/app.ts` | [CSRF](https://noctcore.github.io/auth/learn/csrf/) |
| Organisation members behind the membership guards | `src/app.ts` | [Membership guards](https://noctcore.github.io/auth/build/membership/) |
| Sign-in through OpenID Connect, Google, GitHub and Discord | `src/app.ts` | [OAuth and OIDC](https://noctcore.github.io/auth/build/oidc/) |
| A CLI signing in with a device code and receiving an API key | `src/device-cli.ts` | [Device-code login](https://noctcore.github.io/auth/build/device-code/) |
| The end-to-end tests against real services | `tests/e2e.int.test.ts` | [Testing](https://noctcore.github.io/auth/security/testing/) |

### Sign-in through a provider

Sign-in through an OpenID Connect provider (`@noctcore/auth/oauth`) is on when `createApp` gets `oidc` (issuer, client id and secret, and the `redirect_uri` registered with the provider). The routes are under `/api/oauth/idp/`, listed at the top of `src/app.ts`. `tests/oauth.int.test.ts` runs sign-up, sign-in, linking and unlinking against a provider in the test process (`tests/fixture-idp.ts`), so no real provider is called.

Google, GitHub and Discord are on when `createApp` gets their credentials in `providers` (`npm start` reads `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`, and the same for `GITHUB_` and `DISCORD_`), with the routes under `/api/oauth/google/`, `/api/oauth/github/` and `/api/oauth/discord/`; register `<APP_ORIGIN>/api/oauth/<id>/callback` as the redirect URI at each. `tests/providers.int.test.ts` signs up and signs in through all three against fakes in the test process (`tests/fixture-providers.ts`).

### CSRF

Every unsafe request (except the two device-code CLI routes, which read no cookie) needs an allowed `Origin`, `Sec-Fetch-Site: same-origin` whenever the browser sends it, and an `X-CSRF-Token` header matching the `csrf` cookie, signed and bound to the current session (a new token is handed out whenever the session changes).

### A CLI login

`APP_URL=http://localhost:3000 npm run device-cli` starts a login and prints the code; sign in, send `POST /api/device/approve` with `{ user_code, started_on_my_device: true }`, and the CLI's next poll gets the key, which `GET /api/keys/whoami` accepts as `Authorization: Bearer <key>`. The two CLI routes (`/api/device/code`, `/api/device/token`) read no cookie and skip the CSRF check; the approval routes keep it. `tests/device-code.int.test.ts` runs the scripted CLI against the app.

## Walkthrough

1. `src/app.ts`: hashes passwords with Argon2id (`argon2id()` in `createAuth`). Stops: a leaked table of password hashes being cracked offline ([Learn: Passwords](https://noctcore.github.io/auth/learn/passwords/)).
2. `src/app.ts`: refuses every unsafe request unless the `Origin` is the app's own, `Sec-Fetch-Site` agrees and the `X-CSRF-Token` header matches a signed cookie token bound to the session (or, before sign-in, to a per-browser pre-session id). Stops: another site making the user's browser send a request with the cookie attached, login CSRF included ([Learn: CSRF](https://noctcore.github.io/auth/learn/csrf/)).
3. `src/app.ts`: answers every failure through `toPublicError`, so an unknown address and a wrong password get the same code. Stops: a list of addresses telling the attacker who has an account ([Learn: Enumeration](https://noctcore.github.io/auth/learn/enumeration/)).
4. `src/app.ts`: sends the reset link with the token in the URL fragment (`urls.resetPassword`), which the browser never sends to a server or a log. Stops: a reset token leaking through access logs or a `Referer` header ([Learn: Password reset](https://noctcore.github.io/auth/learn/password-reset/)).
5. `src/app.ts`: reads the client address with `clientIp` and `trustedHops: 0`, the setting for no proxy in front, so `X-Forwarded-For` is ignored. Stops: a client choosing its own IP to dodge the per-IP limits ([Learn: Trust proxy and client IPs](https://noctcore.github.io/auth/learn/trust-proxy-and-client-ips/)).
6. `src/app.ts`: sends every answer through `enforceNoStore`, which makes it `private, no-store`. Stops: a cache in front of the app handing one visitor's session response to another ([Learn: Caches in front of the app](https://noctcore.github.io/auth/learn/trust-proxy-and-client-ips/#caches-in-front-of-the-app)).
7. `src/app.ts`: wires the membership plugin with a `canManage` rule, reading roles from the store on every request instead of copying them into sessions. Stops: a removed or demoted member keeping their old privileges in a session that is still alive ([Learn: Revocation races](https://noctcore.github.io/auth/learn/revocation-races/)).
8. `src/app.ts`: wires the OAuth plugin, which links a provider account only from a live, fresh session of a verified account and ties each callback to the browser that started it. Stops: a provider sign-in handing an account to whoever controls the provider side or the link ([Learn: Account linking](https://noctcore.github.io/auth/learn/account-linking/)).
9. `src/app.ts`: refuses to approve a device login unless the request says `started_on_my_device: true`, then calls `auth.deviceCode.approve`, which needs a fresh session (`src/device-cli.ts` is the CLI side). Stops: an attacker starting a login on their own machine and getting the victim to approve it ([Learn: Device codes](https://noctcore.github.io/auth/learn/device-codes/)).
10. `src/app.ts`: mints an API key only through a device login, with scopes capped and `isActive: 'no-disabled-accounts'`. Stops: a stolen session minting a key that outlives it ([Learn: API keys](https://noctcore.github.io/auth/learn/api-keys/)).

## Make it yours

- Replace `src/app.ts`'s routes with your own and keep the checks at the top of the request handler (CSRF, then the session) in front of them.
- `trustedHops: 0` is right with no proxy only: behind one, count the proxies as the [trust proxy page](https://noctcore.github.io/auth/learn/trust-proxy-and-client-ips/) says.
- Swap the mail printer for a real mailer (`mailer` in `createAuth`), and drop the plugins you do not use (membership, OAuth, API keys, device codes) together with their tables in `prisma/schema.prisma`.
- Add your own columns to the user model and map them in `prismaStores`.

## Tests and updating

`npm test` runs the unit tests. `npm run test:integration` runs the end-to-end tests against the services in `DATABASE_URL` and `REDIS_URL`. `npm run bench:stores` compares the Redis and PostgreSQL session and counter stores on your machine.

The kit depends on `@noctcore/*` through caret ranges (`^<version>`) of the version named in the header line above. To update, bump those three ranges and the pinned dependencies in `package.json` together, then run `npm install` and `npm test`.

### Updating the schema

The `Auth*` models in `prisma/schema.prisma` are copies of `node_modules/@noctcore/auth-prisma/prisma/auth.prisma` (a stable path the package keeps). After you upgrade `@noctcore/auth-prisma`, copy the models you use again, replacing the old ones, and apply the change with `npm run db:push` (or your own migration command). Models of your own stay as they are. In the repository, `scripts/kit-schemas.test.ts` fails when a kit's copy differs from the shipped one.

### Inside the noctcore/auth repository

`bun run services:up` at the root starts the services. The examples share one database with the adapters' tests, so run this example's scripts through `bun scripts/run-example.ts basic <script>` from the root (for example `bun scripts/run-example.ts basic test:integration`), which gives it a Postgres schema of its own.
