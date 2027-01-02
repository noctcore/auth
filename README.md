<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/brand/readme-header-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/brand/readme-header-light.svg">
    <img src="assets/brand/readme-header-light.svg" width="100%" alt="noctcore auth. Authentication for TypeScript servers, one readable module per attack.">
  </picture>

  <p><strong>Authentication for TypeScript servers in the spirit of Lucia: small modules you can read in an afternoon, each one tied to the attack it stops.</strong></p>

  <p>
    <a href="https://github.com/noctcore/auth/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/noctcore/auth/ci.yml?branch=main&style=flat&label=ci" alt="CI status"></a>
    <a href="https://scorecard.dev/viewer/?uri=github.com/noctcore/auth"><img src="https://api.scorecard.dev/projects/github.com/noctcore/auth/badge" alt="OpenSSF Scorecard"></a>
    <a href="https://www.bestpractices.dev/projects/17729"><img src="https://www.bestpractices.dev/projects/17729/badge" alt="OpenSSF Best Practices: passing"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-3b4a8c?style=flat" alt="MIT license"></a>
    <a href="#status"><img src="https://img.shields.io/badge/status-early%20development-b45309?style=flat" alt="Status: early development"></a>
    <a href="https://noctcore.github.io/auth/start/runtime-support/"><img src="https://img.shields.io/badge/node-%3E%3D22-3b4a8c?style=flat" alt="Node 22 or later; Bun, Deno and Cloudflare Workers tested, see runtime support"></a>
  </p>

  <p>
    <a href="https://noctcore.github.io/auth/"><strong>Docs</strong></a>
    &nbsp;·&nbsp;
    <a href="examples/basic"><strong>Example app</strong></a>
    &nbsp;·&nbsp;
    <a href="CONTRIBUTING.md"><strong>Contributing</strong></a>
    &nbsp;·&nbsp;
    <a href="SECURITY.md"><strong>Security</strong></a>
  </p>
</div>

<a id="status"></a>

> [!WARNING]
> **Early development.** This library is not ready for production apps yet. The API may
> change in any release before 1.0. The 0.x versions are on npm, but they are previews: try
> them, read the source, open issues, and do not put real users behind it yet.

## What it is

Most auth bugs are not exotic. A reset link that works twice, a session that survives a password
change, a login form that tells an attacker which emails have accounts, a rate limit keyed on an
IP the client chose itself. I wrote this library so that each of those has one small module whose
first comment names the mistake, and whose code you can check against that comment.

The app keeps its own routes. The package ships the logic, the stores and the checks; flows return
results instead of throwing HTTP errors, and plugins add flows (functions), never endpoints.

| Module | The attack or mistake it exists for |
|---|---|
| Sessions | Stolen or forgotten sessions: opaque 32-byte tokens stored only as a SHA-256, idle and absolute expiry, and revocation that a racing login cannot undo (the epoch fence) |
| Passwords | Offline cracking and credential stuffing: Argon2id with rehash on login, a length-only policy (12 to 256), and a k-anonymity breached-password check |
| One-time tokens | Replayed or guessed links and codes: single use, purpose bound, hashed at rest, codes HMACed with an attempt cap enforced before the comparison |
| Throttle | Brute force and lockout abuse: per-door rate limits that fail closed, two lockout budgets, capped exponential backoff with no permanent lock by default (an admin-cleared tier is opt-in), trusted devices |
| CSRF | Cross-site requests riding the user's cookies: `Sec-Fetch-Site`, an Origin allowlist and a signed double-submit token bound to the session |
| Client IP | Spoofed `X-Forwarded-For`: trust exactly as many proxy hops as you run, counted from the right |
| Captcha | Bots on the login, register, reset and verification resend doors: a Turnstile verifier that checks hostname and action, and treats an outage as a failure, never a pass |
| OAuth and OIDC | Account takeover through a provider: the identity is the provider and its subject, never the address; state, PKCE and nonce in one `__Host-` cookie; an existing account is linked only when the provider vouches for the address and the account has no second factor |
| API keys | Leaked or over-powered machine credentials: a public prefix, only the SHA-256 stored, a required expiry, the `Authorization` header only, and never more than the owner may do |
| Device codes | A phished approval on a CLI login: counted user-code guesses, a server-enforced poll interval and a credential minted once, at the poll |
| Flows | Account enumeration: register, login and the reset request answer the same way whether or not the address has an account |

## Security defaults

Every default is written down in the source with its reason; where published guidance disagrees,
the stricter value wins.

- **Sessions:** 24 h absolute, 30 min idle; with "remember me", 30 d absolute and 7 d idle. At most
  10 per user. Cookies are `Secure`, `HttpOnly`, `SameSite=Lax` and `__Host-` prefixed.
- **Passwords:** Argon2id at 19 MiB, 3 passes, 1 lane. Hashes made with older parameters are
  upgraded after a successful login, with a compare-and-set so a concurrent password change wins.
- **Lockout:** 5 attempts per account and IP and 10 per account in 15 minutes. Locks start at 5
  minutes, triple each time and stop at 1 hour. A new lock mails the owner. A locked account
  answers exactly like a wrong password.
- **Email verification:** 8-digit codes valid for 15 minutes. **Password reset:** single-use links
  valid for 1 hour, or codes exchanged for a short ticket.
- **Fresh auth:** sensitive actions need a credential proof from the last 10 minutes.
- **Two-factor (optional plugin):** TOTP with one step of drift and replay protection, 5 code
  attempts per account in 15 minutes from every IP, ten single-use recovery codes stored as HMACs,
  and a 10-minute step-up for sensitive actions. A reset of a two-factor account asks for the code.
- **OAuth and OIDC (optional plugin):** one `__Host-` state cookie of 10 minutes, PKCE S256, link only
  by a provider-vouched address into an account with no second factor, fresh authentication to link
  or unlink, and a `returnTo` allowlist.
- **API keys (optional plugin):** 256-bit secrets stored as a SHA-256, an expiry of 365 days at most,
  accepted only from the `Authorization` header and capped at the owner's current rights.
- **Device codes (optional plugin):** 9-character user codes, every attempt counted before the
  comparison, a 5 second poll interval and a credential that goes to exactly one poll.
- **Registration:** enumeration safe by default. A taken address gets the same answer plus an
  "account exists" mail to its owner.

## Rotating the server secret

`secret` keys the one-time codes, the trusted-device cookies, the session handles and the
plugins' keyed hashes (the two-factor recovery codes).
Sessions never depend on it. To rotate it without voiding those values at once, keep the old one
as `previousSecret` for a grace window:

```ts
createAuth({
  // ...
  secret: process.env.AUTH_SECRET!, // the new secret
  previousSecret: process.env.AUTH_SECRET_PREVIOUS || undefined, // the one it replaced
});
```

1. **Deploy** with the new secret in `secret` and the old one in `previousSecret` (a list, newest
   first, if a second rotation starts before the first ends). Every key is derived from each
   secret. New codes, device cookies, handles and keyed hashes are made under `secret` only;
   values from before the rotation still verify under the old one, each key tried in constant
   time. Startup fails when a previous secret equals `secret` or another previous one, or is
   shorter than 32 bytes. A rolling deploy needs care: an instance still on the old secret alone
   cannot verify what an instance on the new one issued, so deploy twice, first with the current
   secret in `secret` and the new one in `previousSecret` (every instance verifies under both),
   then swap them.
2. **Let the old values age out.** Codes expire within minutes, a session list shows the new
   handles at once, and each sign-in writes a new device cookie. The longest-lived value is the
   device cookie: wait out `throttle.lockout.deviceMaxAge` (30 days by default).
3. **Two-factor recovery codes never expire**, so a set made before the rotation works only while
   the old secret stays configured. Before you remove it, ask users with a factor to make a new
   set (`regenerateRecoveryCodes`) once every instance runs the new `secret` (a set made during the first deploy of a rolling deploy is made under the old secret and stops working when you remove it), or accept that their old codes stop working. Invitations
   do not depend on the secret: their tokens are stored as a SHA-256, under no key.
4. **Remove `previousSecret`.** From then on a value made under the old secret is refused, exactly
   as after a rotation without a grace window. Delete the variable or leave it unset: an empty
   `AUTH_SECRET_PREVIOUS=` reaches `createAuth` as an empty string, which is not "unset" and
   stops startup with "previousSecret must be at least 32 bytes" (the `|| undefined` above turns
   it into unset).

After a suspected leak, rotate without `previousSecret`, or keep the window to minutes. While the
old secret is accepted, whoever holds it can still forge device cookies and code HMACs that
verify.

## Packages

| Package | What it holds |
|---|---|
| [`@noctcore/auth`](packages/auth) | The framework-free core: primitives, sessions, tokens, throttle, flows and plugin seams. `@noctcore/auth/argon2` holds the Argon2id hasher (optional native peer `@node-rs/argon2`); `@noctcore/auth/password-policy` holds the browser-sized password length policy check with no server modules or Node imports; `@noctcore/auth/messages` holds the browser-sized catalogue of result codes and mail events with default English messages and `messageFor`; `@noctcore/auth/cipher` holds `aesGcmCipher`, the AES-256-GCM `SecretCipher` for TOTP secrets and provider tokens (WebCrypto, key rotation by key id); `@noctcore/auth/legacy-hashes` holds `migratingHasher` and the verify-only bcrypt, scrypt, PBKDF2 and HMAC-pepper verifiers for imported password hashes; `@noctcore/auth/two-factor` holds the two-factor plugin (TOTP, recovery codes, trusted devices, step-up); `@noctcore/auth/membership` holds the membership guards (self-target, last admin, revocation on a role change); `@noctcore/auth/invitations` holds the invitations plugin (single-use tokens bound to a verified address); `@noctcore/auth/api-keys` holds the API keys plugin (hashed, scoped, expiring machine credentials shown once); `@noctcore/auth/oauth` holds the OAuth and OIDC plugin (`oidc()` for any OpenID Connect provider and `google()`, `github()` and `discord()`, with account linking rules); `@noctcore/auth/device-code` holds the device-code login plugin (a CLI signs in through the browser and receives a session or an API key); `@noctcore/auth/disposable-domains` holds the shipped list of disposable email domains for `email.domainPolicy`; `@noctcore/auth/testing` holds in-memory stores, fakes, the store conformance suite and the helpers an app's own tests sign in with (`testUser`, `testSession`, a test captcha and identity provider), refused in production |
| [`@noctcore/auth-redis`](packages/auth-redis) | `SessionStore`, `CounterStore` and the two-factor, membership and invitations plugins' stores on ioredis (no API key or provider account store: use Prisma or your own) |
| [`@noctcore/auth-prisma`](packages/auth-prisma) | `UserStore`, `TokenStore` and the two-factor, membership, invitations, API keys and OAuth provider account (`PrismaProviderAccountStore`) plugins' stores on Prisma 7, `SessionStore` and `CounterStore` on PostgreSQL for apps without Redis, plus the schema to merge into yours |
| [`@noctcore/auth-drizzle`](packages/auth-drizzle) | `UserStore` and `TokenStore` on Drizzle ORM, `SessionStore` and `CounterStore` on PostgreSQL, the OAuth plugin's `DrizzleProviderAccountStore` (no other plugin stores), table definitions, a column map for your own user table and a migration check |
| [`@noctcore/auth-nestjs`](packages/auth-nestjs) | A NestJS module: a closed-by-default session guard, CSRF middleware, decorators and trust-proxy setup |
| [`@noctcore/auth-trpc`](packages/auth-trpc) | tRPC middlewares: a session context, guarded procedures, CSRF on mutations, safe error mapping and Zod schemas, for plain tRPC and nestjs-trpc |
| [`@noctcore/auth-nextjs`](packages/auth-nextjs) | Next.js App Router helpers: the session in Server Components, Server Actions and Route Handlers guarded by CSRF and the session check, cookie writes and a presence-only proxy |

Any store that passes the conformance suite in `@noctcore/auth/testing` works, so Redis and Prisma
are a starting point, not a requirement (a Drizzle project uses [`@noctcore/auth-drizzle`](https://noctcore.github.io/auth/build/drizzle/)). A project with PostgreSQL and no Redis can keep sessions
and counters in PostgreSQL too ([Running without Redis](https://noctcore.github.io/auth/build/without-redis/)). All packages share one version.

```sh
bun add @noctcore/auth @node-rs/argon2   # 0.x: pre-1.0, the API may change in any release
bun add @noctcore/auth-redis @noctcore/auth-prisma   # the store adapters, as you need them
# or @noctcore/auth-drizzle for Drizzle, plus an adapter for your framework:
bun add @noctcore/auth-nestjs @noctcore/auth-trpc @noctcore/auth-nextjs
```

## Quick look

Wire the stores once:

```ts
import { clientIp, createAuth, pwnedPasswords, serializeCookie, toPublicError } from '@noctcore/auth';
import { argon2id } from '@noctcore/auth/argon2';
import { prismaStores } from '@noctcore/auth-prisma';
import { redisStores } from '@noctcore/auth-redis';

const { users, tokens } = prismaStores({ delegate: prisma.user, tokenDelegate: prisma.authToken });
const { sessions, counters } = redisStores(redis, { prefix: 'app:' });

const auth = createAuth({
  stores: { users, tokens, sessions, counters },
  password: { hasher: argon2id(), breachCheck: pwnedPasswords() },
  secret: process.env.AUTH_SECRET!, // 32 bytes or more
  urls: { resetPassword: (token) => `https://app.example/reset-password#${token}` },
  mailer, // sends verification codes, reset links and lock notices
});
```

Then call flows from your own routes:

```ts
const meta = {
  ip: clientIp({ remoteAddress: req.socket.remoteAddress, trustedHops: 0 }) ?? 'unknown',
  userAgent: req.headers['user-agent'] ?? '',
};

const result = await auth.login({
  email: body.email,
  password: body.password,
  deviceToken: auth.readDeviceToken(req.headers.cookie),
  meta,
});

if (!result.ok) {
  // A wrong password, an unknown email and a locked account give the same answer.
  return reply(401, { error: toPublicError(result) });
}

if (result.value.kind === 'session') {
  const { cookie, deviceCookie } = result.value.session;
  setHeader('set-cookie', [cookie, deviceCookie].map(serializeCookie));
}

// On every later request:
const session = await auth.validateRequest({ token: auth.readSessionToken(req.headers.cookie), meta });
```

[`examples/basic`](examples/basic) is a complete JSON API on `node:http` with register, login,
email verification, sessions, logout and CSRF protection, organisations with the membership guards,
sign-in through an OpenID Connect provider and through Google, GitHub and Discord, API keys and a
device-code CLI login, plus end-to-end tests against real Redis and PostgreSQL.
[`examples/nestjs-drizzle`](examples/nestjs-drizzle) is a NestJS app on Drizzle and PostgreSQL
only (no Redis), with email verification, password reset, GitHub sign-in and linking, a cleanup
job, the migration check, and a compile test that boots the whole app and pins the routes open
without a session.
[`examples/nextjs-prisma`](examples/nextjs-prisma) is a Next.js 16 App Router app on
`@noctcore/auth-nextjs` (Server Actions, Route Handlers and the presence-only proxy) on Prisma
and Redis, with email verification, two-step sign-in with recovery codes and remembered devices,
GitHub sign-in and linking, API keys a script can call, and a Playwright suite for each flow.

Each example is a kit you can copy out and run on its own, with its own `.env.example`,
`docker-compose.yml` and dev container; its README has the steps:

```sh
npx degit noctcore/auth/examples/basic my-app   # or examples/nestjs-drizzle, examples/nextjs-prisma
```

The kits on `main` follow `main`, so they can use a change that is not released yet. For a copy
that matches a release, add its release tag:
`npx degit noctcore/auth/examples/basic#v<version> my-app`. Each kit's README states the first
release tag that holds it (0.15.0 and earlier tags hold examples that only run inside the
repository).

## Docs

The docs site, with a Learn guide that explains every defense in plain terms, lives at
[noctcore.github.io/auth](https://noctcore.github.io/auth/). Every source module also starts with a
comment that says what it defends against, and the package READMEs cover the adapters.

Before going live, read the [Going to production](https://noctcore.github.io/auth/start/going-to-production/) checklist.

For AI assistants, the site serves [llms.txt](https://noctcore.github.io/auth/llms.txt),
[llms-full.txt](https://noctcore.github.io/auth/llms-full.txt) and
[llms-small.txt](https://noctcore.github.io/auth/llms-small.txt), and every page as Markdown (the
page address without its trailing slash, plus `.md`). The page
[Use with AI assistants](https://noctcore.github.io/auth/start/ai-assistants/) has a rules block for
`AGENTS.md`, and [`skills/noctcore-auth`](skills/noctcore-auth/SKILL.md) is an agent skill that
routes a task to the right page or starter kit.

## Development

```sh
bun install
bun run build
bun run format:check && bun run lint && bun run typecheck
bun run test                 # unit tests on in-memory fakes
bun run services:up          # Redis and Postgres in Docker
bun run test:integration     # conformance on the real backends (reads .env.example values)
```

## Contributing

Issues and pull requests are welcome. Please open an issue first for anything larger than a small
fix, so we can agree on the shape before you write code. [CONTRIBUTING.md](CONTRIBUTING.md) covers
the layout, the checks, the conventions and changesets. Everyone taking part follows the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Security

This is authentication code, so most bugs in it are security bugs. Please do not open a public
issue for a vulnerability; [SECURITY.md](SECURITY.md) explains how to report it privately and what
counts. The [threat model](docs/THREAT_MODEL.md) says what the library defends against and what it
leaves to the app, and [How this library is tested](https://noctcore.github.io/auth/security/testing/)
lists every gate a change has to pass.

## License

[MIT](LICENSE)
