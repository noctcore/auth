# Example: node:http with Prisma and Redis

A small JSON API on `@noctcore/auth`: register, sign in, verify the address with a code, read the account, list sessions, sign out, and manage an organisation's members with the membership guards (no acting on yourself, owners above admins, no removing or demoting the last admin). It wires every piece a production app needs (Argon2id, the Prisma and Redis stores, the session cookie, CSRF protection) without a framework, so each step is visible in `src/app.ts`.

```sh
bun run services:up                      # Redis and PostgreSQL from docker-compose.yml (repo root)
cd examples/basic
bun run generate && bunx prisma db push  # creates the tables in the "example" schema
AUTH_SECRET=$(openssl rand -hex 32) CSRF_SECRET=$(openssl rand -hex 32) bun start
```

Mail is printed to stdout. `bun run test:integration` runs the end-to-end test against the same services.

Sign-in through an OpenID Connect provider (`@noctcore/auth/oauth`) is on when `createApp` gets `oidc` (issuer, client id and secret, and the `redirect_uri` registered with the provider). The routes are under `/api/oauth/idp/`, listed at the top of `src/app.ts`. `tests/oauth.int.test.ts` runs sign-up, sign-in, linking and unlinking against a provider in the test process (`tests/fixture-idp.ts`), so no real provider is called.

Google, GitHub and Discord are on when `createApp` gets their credentials in `providers` (`bun start` reads `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`, and the same for `GITHUB_` and `DISCORD_`), with the routes under `/api/oauth/google/`, `/api/oauth/github/` and `/api/oauth/discord/`; register `<APP_ORIGIN>/api/oauth/<id>/callback` as the redirect URI at each. `tests/providers.int.test.ts` signs up and signs in through all three against fakes in the test process (`tests/fixture-providers.ts`).

CSRF: every unsafe request needs an allowed `Origin`, `Sec-Fetch-Site: same-origin` whenever the browser sends it, and an `X-CSRF-Token` header matching the `csrf` cookie, signed and bound to the current session (a new token is handed out whenever the session changes).
