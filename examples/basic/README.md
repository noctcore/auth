# Example: node:http with Prisma and Redis

A small JSON API on `@noctcore/auth`: register, sign in, verify the address with a code, read the account, list sessions, sign out, and manage an organisation's members with the membership guards (no acting on yourself, owners above admins, no removing or demoting the last admin). It wires every piece a production app needs (Argon2id, the Prisma and Redis stores, the session cookie, CSRF protection) without a framework, so each step is visible in `src/app.ts`.

## Run it

Copy the kit out of the repository and run it on its own (Node 22.12 or later, and Docker for the services):

```sh
npx degit noctcore/auth/examples/basic my-app
cd my-app
cp .env.example .env          # then set AUTH_SECRET and CSRF_SECRET: openssl rand -hex 32
docker compose up -d --wait   # Redis and PostgreSQL from docker-compose.yml
npm install                   # also generates the Prisma client
npm run db:push               # creates the tables in the public schema
npm start                     # http://localhost:3000
```

The kit on `main` follows `main`, so it can use a change that is not released yet. For a copy that matches a release, add its release tag: `npx degit noctcore/auth/examples/basic#v<version> my-app`. A tag copy works from the first release after 0.15.0: 0.15.0 and earlier tags hold examples that only run inside the repository.

Bun works the same way (`bun install`, `bun run db:push`, `bun run start`). The `.devcontainer` folder opens the kit in a dev container with the services next to it.

Mail is printed to stdout. `npm run test:integration` runs the end-to-end tests against the services in `DATABASE_URL` and `REDIS_URL`. `npm run bench:stores` compares the Redis and PostgreSQL session and counter stores on your machine.

## What is in it

Sign-in through an OpenID Connect provider (`@noctcore/auth/oauth`) is on when `createApp` gets `oidc` (issuer, client id and secret, and the `redirect_uri` registered with the provider). The routes are under `/api/oauth/idp/`, listed at the top of `src/app.ts`. `tests/oauth.int.test.ts` runs sign-up, sign-in, linking and unlinking against a provider in the test process (`tests/fixture-idp.ts`), so no real provider is called.

Google, GitHub and Discord are on when `createApp` gets their credentials in `providers` (`npm start` reads `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`, and the same for `GITHUB_` and `DISCORD_`), with the routes under `/api/oauth/google/`, `/api/oauth/github/` and `/api/oauth/discord/`; register `<APP_ORIGIN>/api/oauth/<id>/callback` as the redirect URI at each. `tests/providers.int.test.ts` signs up and signs in through all three against fakes in the test process (`tests/fixture-providers.ts`).

CSRF: every unsafe request (except the two device-code CLI routes, which read no cookie) needs an allowed `Origin`, `Sec-Fetch-Site: same-origin` whenever the browser sends it, and an `X-CSRF-Token` header matching the `csrf` cookie, signed and bound to the current session (a new token is handed out whenever the session changes).

A CLI signs in through the browser with a device code (`@noctcore/auth/device-code`) and receives an API key (`@noctcore/auth/api-keys`): `APP_URL=http://localhost:3000 npm run device-cli` starts a login and prints the code; sign in, send `POST /api/device/approve` with `{ user_code, started_on_my_device: true }`, and the CLI's next poll gets the key, which `GET /api/keys/whoami` accepts as `Authorization: Bearer <key>`. The two CLI routes (`/api/device/code`, `/api/device/token`) read no cookie and skip the CSRF check; the approval routes keep it. `tests/device-code.int.test.ts` runs the scripted CLI against the app.

## Updating the schema

The `Auth*` models in `prisma/schema.prisma` are copies of `node_modules/@noctcore/auth-prisma/prisma/auth.prisma` (a stable path the package keeps). After you upgrade `@noctcore/auth-prisma`, copy the models you use again, replacing the old ones, and apply the change with `npm run db:push` (or your own migration command). Models of your own stay as they are. In the repository, `scripts/kit-schemas.test.ts` fails when a kit's copy differs from the shipped one.

## Inside the noctcore/auth repository

`bun run services:up` at the root starts the services. The examples share one database with the adapters' tests, so run this example's scripts through `bun scripts/run-example.ts basic <script>` from the root (for example `bun scripts/run-example.ts basic test:integration`), which gives it a Postgres schema of its own.
