# Example: Next.js App Router with Prisma and Redis

A Next.js 16 app on `@noctcore/auth-nextjs`: register, sign in, the account page with the session list and signing another device out, sign out, and a password reset through a mailed link. Every form posts to a Server Action wrapped by `nextAuth.action`, `/api/me` is a Route Handler wrapped by `nextAuth.route`, and `src/proxy.ts` is the presence-only proxy (a redirect and the CSRF cookie, never the check).

## Run it

Copy the kit out of the repository and run it on its own (Node 22.12 or later, and Docker for the services):

```sh
npx degit noctcore/auth/examples/nextjs my-app
cd my-app
cp .env.example .env          # then set AUTH_SECRET and CSRF_SECRET: openssl rand -hex 32
docker compose up -d --wait   # Redis and PostgreSQL from docker-compose.yml
npm install                   # also generates the Prisma client
npm run db:push               # creates the tables in the public schema
npm run dev                   # http://localhost:3100
```

The kit on `main` follows `main`, so it can use a change that is not released yet. For a copy that matches a release, add its release tag: `npx degit noctcore/auth/examples/nextjs#v<version> my-app`. A tag copy works from the first release after 0.15.0: 0.15.0 and earlier tags hold examples that only run inside the repository.

Bun works the same way (`bun install`, `bun run db:push`, `bun run dev`). The `.devcontainer` folder opens the kit in a dev container with the services next to it.

`SECURE_COOKIES=false` (set in `.env.example`) is for plain HTTP on localhost only: in production the cookies are `__Host-` prefixed and need HTTPS. `next build` needs the two secrets too, since the actions are wrapped when their modules load. Mail is printed to stdout. `TRUST_PROXY` is the number of reverse proxies in front of Next.js that append to `X-Forwarded-For`; with `NODE_ENV=production` the app refuses to start without it. `APP_ORIGIN` (default `http://localhost:3100`) is the one origin allowed to post.

- `npm test` runs the unit tests.
- `npm run test:integration` creates the tables, downloads Chromium for Playwright, builds the app with `next build` and runs the Playwright suite against `next start`: the flows above (`e2e/flows.spec.ts`) and the adapter's attacks A123 to A126 in a real browser (`e2e/attacks.spec.ts`), with a second origin on port 3101 for the cross-origin Server Action. It uses the services in `DATABASE_URL` and `REDIS_URL`, or the ports `docker compose` publishes when they are unset.
- `npm run test:e2e` runs the suite again once the tables and Chromium are there.

## Updating the schema

The `AuthToken` model in `prisma/schema.prisma` is a copy of the one in `node_modules/@noctcore/auth-prisma/prisma/auth.prisma` (a stable path the package keeps). After you upgrade `@noctcore/auth-prisma`, copy the models you use again, replacing the old ones, and apply the change with `npm run db:push` (or your own migration command). Models of your own stay as they are. In the repository, `scripts/kit-schemas.test.ts` fails when a kit's copy differs from the shipped one.

## Inside the noctcore/auth repository

`bun run services:up` at the root starts the services. The examples share one database with the adapters' tests, so run this example's scripts through `bun scripts/run-example.ts nextjs <script>` from the root (for example `bun scripts/run-example.ts nextjs test:integration`), which gives it a Postgres schema of its own.
