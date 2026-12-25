> **Warning:** early 0.x releases are not meant for production apps yet. The API may have breaking changes between minor versions until 1.0.

# @noctcore/auth-nestjs

A NestJS module for [`@noctcore/auth`](https://github.com/noctcore/auth): a session guard that is closed by default, CSRF middleware that runs before any guard, decorators for the current user and session, and a trust-proxy setup that refuses to guess in production.

```ts
import { Module } from '@nestjs/common';
import { AuthModule, trustedHopsFromEnv } from '@noctcore/auth-nestjs';

@Module({
  imports: [
    AuthModule.forRoot({
      auth, // the createAuth(...) result
      trustedHops: trustedHopsFromEnv(process.env),
      csrf: { secrets: [process.env.CSRF_SECRET], allowedOrigins: ['https://app.example'] },
      roles: (user) => [user.role],
    }),
  ],
})
export class AppModule {}
```

- **Closed by default.** `SessionGuard` is registered globally and refuses every route without a valid session (401) unless the route or its controller carries `@Public()`. It validates the session through the core only and loads the user from your store on every request.
- **CSRF before any guard.** On every unsafe method the `Origin` must be allowed, `Sec-Fetch-Site` must say `same-origin` when sent, and the double-submit token must be bound to this session or pre-session. A refusal is a 403 with one fixed body, answered by the middleware itself, and the guard refuses any unsafe request the middleware did not see (Nest versions differ in which routes reach a middleware). `csrf.exempt` lists paths (a webhook) that skip it.
- **CSRF before the body parsers.** Nest runs middleware after Express's body parsers, so the module's middleware refuses a forged request only after its body is read. `app.use(csrfGate(app))` in `main.ts`, after `NestFactory.create` and before `app.listen`, runs the same check with the same options ahead of the parsers, and the middleware hands on what the gate let through, so each request is checked once. A safe request a later middleware rewrites to an unsafe method is judged again, so mount a method override before the gate or not at all, and mount raw handlers such as webhooks and static assets before it (or list webhooks in `csrf.exempt`). Without the gate, the middleware still checks every request.
- **Decorators.** `@CurrentUser()`, `@CurrentSession()` and `@AuthMeta()` (the `RequestMeta` for the flows); `@RequireRole(...)`, read fresh on every request; `@RequireFreshAuth(maxAge?)`, which can only shorten the core's `freshAuthAge`.
- **Cookies.** `SessionCookies.set(res, issued)` writes a new session with a CSRF token bound to it (sign-in and every rotation); `SessionCookies.signOut(req, res)` ends one.
- **Trust proxy.** `trustedHopsFromEnv` reads `TRUST_PROXY` as a hop count counted from the right, or as a list of proxy addresses, CIDR ranges and the Express presets `loopback`, `linklocal` and `uniquelocal`; it refuses `true`, counts above 16 and unknown entries, and refuses an unset value in production. `configureTrustProxy(app, process.env)` sets Express's `trust proxy` to the same value. `clientIpHeader: 'cf-connecting-ip'` (off by default) reads the client IP from your edge's header; it needs a proxy list naming the edge and is read only from a socket address inside it.
- **Flush on shutdown.** The module awaits `auth.flush()` in `beforeApplicationShutdown`, before any `onApplicationShutdown` hook closes your connections, so background mail sends finish first. The wait is bounded by `shutdownTimeout` (10 seconds by default); whatever is still running then is logged and abandoned, so a hung mailer cannot keep the app from closing. Call `app.enableShutdownHooks()` so SIGTERM runs it.
- **A compile test.** `describeRoutes(app)` lists every route with its rule, so a test can boot the whole app and pin the routes open without a session.

- **Contradictions refused at boot.** A route that is `@Public()` and also requires a role or fresh auth, or uses `@RequireRole()` without the `roles` option, stops the app at startup with the route's name.

The module does not translate flow results: your controllers send `toPublicError(result)`. The OAuth plugin adds six public codes to that vocabulary, `oauth_failed`, `oauth_link_required`, `oauth_account_in_use`, `oauth_reconnect_required`, `last_sign_in_method` and `email_unverified`, which a controller maps to a status of its own (the example app's `examples/nestjs-drizzle/src/errors.ts` maps a few codes and sends every other code as 400).

Needs NestJS 11 or 12 on the Express platform, and `experimentalDecorators` in your `tsconfig.json`. HTTP controllers only: GraphQL resolvers, WebSocket gateways and microservice handlers are not supported yet and are refused unless `@Public()`. Fastify is not supported yet. The package is ES module only and has no `require` entry: a CommonJS TypeScript project compiled with TypeScript 5.8 or later and `module: nodenext` on Node 22.12 or later imports it as usual, while one on an older TypeScript or compiled with `module: node16` gets TS1479 and, like a CommonJS app on an older Node, loads it with `await import('@noctcore/auth-nestjs')`. The other choice is to stay on the previous version, which ships a CommonJS build.

The guide, with the guard order and the trust-proxy rule: [Use with NestJS](https://noctcore.github.io/auth/build/nestjs/). A full app with its tests: [`examples/nestjs-drizzle`](https://github.com/noctcore/auth/tree/main/examples/nestjs-drizzle).
