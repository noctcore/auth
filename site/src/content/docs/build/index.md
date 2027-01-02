---
title: Build
description: Guides for wiring the library into an app.
---

Each guide builds on [Getting started](/auth/start/getting-started/), and its code is compiled with the site, so it matches the current API.

- [A Node server with Redis and Prisma](/auth/build/node-server/): configuration from the environment, trusted proxies, all three CSRF layers, email verification and password reset routes.
- [The link page](/auth/build/link-page/): the framework-free page a mailed reset, verification, invitation or revert link opens, and the response headers it needs.
- [Running without Redis](/auth/build/without-redis/): sessions, revocation epochs and rate-limit counters on PostgreSQL, the cleanup job and its index, and what you give up against Redis.
- [Drizzle stores](/auth/build/drizzle/): all four stores on Drizzle ORM and PostgreSQL, the column map for your own user table, the columns to keep out of your selects, and a check that refuses a migration dropping what the stores need.
- [Mail into your templates and queue](/auth/build/mail/): one template per mail event, a queue in front of SMTP, and password reset jobs on your own worker.
- [Translating results and mails](/auth/build/translating/): a message per result code in each language with `messageFor` and a map the build checks, the codes that must keep one generic message, and default mail templates to copy and translate.
- [Use with NestJS](/auth/build/nestjs/): the module, the guard order, CSRF before any guard, the trust-proxy rule and a compile test that pins the open routes.
- [Use with Next.js](/auth/build/nextjs/): the session in Server Components, Server Actions and Route Handlers wrapped so the CSRF check and the session guard run first, a proxy that only redirects, client IPs through `trustedHops`, caching, and a Playwright suite against a production build.
- [Use with tRPC](/auth/build/trpc/): the session context on the Node and fetch adapters, guarded procedures, CSRF on mutations, cookies on rotation, safe error mapping and the checks to run in a test.
- [A browser app on tRPC](/auth/build/trpc-spa/): the tRPC kit's single-page client, with the CSRF token read from its cookie, mailed tokens in the fragment, links confirmed on a click, sessions that end in another tab, a sentence per result code, the second-factor screen and the production headers.
- [Writing a store adapter](/auth/build/store-adapter/): what each store must guarantee, and how to run the conformance suite from `@noctcore/auth/testing` against yours.
- [Testing your app](/auth/build/testing-your-app/): users and sessions for your own tests through the real flows, on memory stores in unit and integration tests and on your stores end to end, a Playwright browser that starts signed in from a global setup, and the test captcha and identity provider.
- [Two-factor](/auth/build/two-factor/): TOTP with recovery codes and trusted devices, a cipher for the secrets, the login challenge, step-up for your own sensitive actions, and moving existing TOTP users over.
- [Email change](/auth/build/email-change/): fresh authentication and the second factor to ask, a code to the new address, a revert link to the old one, and what each answer means for the routes.
- [Email domains](/auth/build/email-domains/): denying throwaway mail services with the shipped list, allowing only your company's domains, or deciding per domain yourself, with one rule at every door that brings an address in and one neutral answer.
- [Membership guards](/auth/build/membership/): changing roles and removing members without acting on yourself, without leaving an organisation with no admin, with roles read from the store on every call (a demoted admin loses the right at once), and session revocation when your app asks for it.
- [Closing accounts](/auth/build/closing-accounts/): disabling an account for a ban, a suspension, a fraud hold or dormancy, with every flow refusing it, its sessions, links, keys and trusted devices ended, a sign-in racing the disable fenced, and opening it again.
- [Required actions](/auth/build/required-actions/): making a user finish something before the app opens for them (a forced password change after a leak or a breached password at sign-in, a verified address, new terms), with the session confined to the routes marked for it instead of ended.
- [Account deletion](/auth/build/account-deletion/): erasing an account across every store, by support or by its owner, with a grace period and a cancel link, the last admin of a scope, a retry after a failed step, and what the audit trail keeps.
- [Support tools](/auth/build/support-tools/): a support page behind your own role check that lists where a user is signed in by handle, ends one of those sessions (deleting the replacement a re-issue of it already under way mints) or all of them through the epoch fence, and mails a normal reset to the account's own address, never handing support a password, a link or a way past the second factor.
- [Invitations](/auth/build/invitations/): inviting someone to an organisation by email, so they accept into their verified account or create one, with single-use tokens bound to the address and no way past a second factor.
- [Generic OIDC](/auth/build/oidc/): sign-in through any OpenID Connect provider, with a verified ID token, a state bound to the browser, linking rules that never hand an account to whoever controls an address, and the interface a named provider implements.
- [Google](/auth/build/google/), [Microsoft Entra ID](/auth/build/entra-id/), [GitHub](/auth/build/github/) and [Discord](/auth/build/discord/): registering the app, the scopes and the redirect URI, and what each provider vouches for before an address may link.
- [API keys](/auth/build/api-keys/): keys for bots, scripts and CLIs, created by a fresh owner with the second factor, checked only from the `Authorization` header, capped at the owner's rights on every request, a one-time grant for a device-code login, and registration with secret scanners.
- [Device-code login](/auth/build/device-code/): signing a CLI in through the browser with a short code, the start and poll routes the CLI calls, an approval that needs a fresh signed-in user who says the login is theirs, and a credential minted once, for the CLI only.
- [Migrating an existing app](/auth/build/migrating-an-app/): the slice order for an app that already has users, the decisions to take first, a hasher that reads the old password format, and what must hold for a rollback.
