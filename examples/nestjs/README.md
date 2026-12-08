# Example: NestJS with Prisma and Redis

The same JSON API as [the node:http example](https://github.com/noctcore/auth/tree/main/examples/basic), on NestJS with `@noctcore/auth-nestjs`: register, sign in, read the account, list sessions, re-authenticate, change the password behind a fresh proof, an admin route, sign out. Every route needs a session unless it says `@Public()`.

## Run it

Copy the kit out of the repository and run it on its own (Node 22.12 or later, and Docker for the services):

```sh
npx degit noctcore/auth/examples/nestjs my-app
cd my-app
cp .env.example .env          # then set AUTH_SECRET and CSRF_SECRET: openssl rand -hex 32
docker compose up -d --wait   # Redis and PostgreSQL from docker-compose.yml
npm install                   # also generates the Prisma client
npm run db:push               # creates the tables in the public schema
npm start                     # http://localhost:3000
```

The kit on `main` follows `main`, so it can use a change that is not released yet. For a copy that matches a release, add its release tag: `npx degit noctcore/auth/examples/nestjs#v<version> my-app`. A tag copy works from the first release after 0.15.0: 0.15.0 and earlier tags hold examples that only run inside the repository.

Bun works the same way (`bun install`, `bun run db:push`, `bun run start`). The `.devcontainer` folder opens the kit in a dev container with the services next to it.

Mail is printed to stdout. `TRUST_PROXY` is the number of reverse proxies in front of the app; with `NODE_ENV=production` the app refuses to start without it.

- `npm test` is the compile test: it boots the whole `AppModule` (no services needed), pins the list of routes open without a session, and calls every other route to check it answers 401.
- `npm run test:integration` runs the app end to end against the services in `DATABASE_URL` and `REDIS_URL`: sign-in, rotation, a role granted and taken away in the database, a password change behind a fresh proof.

## Updating the schema

The `AuthToken` model in `prisma/schema.prisma` is a copy of the one in `node_modules/@noctcore/auth-prisma/prisma/auth.prisma` (a stable path the package keeps). After you upgrade `@noctcore/auth-prisma`, copy the models you use again, replacing the old ones, and apply the change with `npm run db:push` (or your own migration command). Models of your own stay as they are. In the repository, `scripts/kit-schemas.test.ts` fails when a kit's copy differs from the shipped one.

## Inside the noctcore/auth repository

`bun run services:up` at the root starts the services. The examples share one database with the adapters' tests, so run this example's scripts through `bun scripts/run-example.ts nestjs <script>` from the root (for example `bun scripts/run-example.ts nestjs test:integration`), which gives it a Postgres schema of its own.
