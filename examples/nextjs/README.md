# Example: Next.js App Router with Prisma and Redis

A Next.js 16 app on `@noctcore/auth-nextjs`: register, sign in, the account page with the session list and signing another device out, sign out, and a password reset through a mailed link. Every form posts to a Server Action wrapped by `nextAuth.action`, `/api/me` is a Route Handler wrapped by `nextAuth.route`, and `src/proxy.ts` is the presence-only proxy (a redirect and the CSRF cookie, never the check).

```sh
bun run services:up                      # Redis and PostgreSQL from docker-compose.yml (repo root)
cd examples/nextjs
bun run generate && bunx prisma db push  # creates the tables in the "example_nextjs" schema
export AUTH_SECRET=$(openssl rand -hex 32) CSRF_SECRET=$(openssl rand -hex 32)
SECURE_COOKIES=false bun run dev         # http://localhost:3100
```

`SECURE_COOKIES=false` is for plain HTTP on localhost only: in production the cookies are `__Host-` prefixed and need HTTPS. `next build` needs the two secrets too, since the actions are wrapped when their modules load. Mail is printed to stdout. `TRUST_PROXY` is the number of reverse proxies in front of Next.js that append to `X-Forwarded-For`; with `NODE_ENV=production` the app refuses to start without it. `APP_ORIGIN` (default `http://localhost:3100`) is the one origin allowed to post.

- `bun run test:integration` creates the tables, downloads Chromium for Playwright, builds the app with `next build` and runs the Playwright suite against `next start`: the flows above (`e2e/flows.spec.ts`) and the adapter's attacks A180 to A183 in a real browser (`e2e/attacks.spec.ts`), with a second origin on port 3101 for the cross-origin Server Action. Set `DATABASE_URL` and `REDIS_URL` when the services are not on the ports `services:up` uses.
- `bun run test:e2e` runs the suite again once the tables and Chromium are there.
