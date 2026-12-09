---
name: noctcore-auth
description: Wire @noctcore/auth into an app the intended way. Use when adding or changing sign-in, sessions, OAuth, API keys, two-factor, a store adapter or CSRF handling in a project that depends on @noctcore/auth or one of its adapters (@noctcore/auth-nextjs, -nestjs, -trpc, -prisma, -drizzle, -redis). It lists the rules that must not be broken and which docs page or starter kit to read for each task.
---

# Using @noctcore/auth

@noctcore/auth is an auth library that returns results, not HTTP responses: your router calls its flows and maps the results. An adapter package puts it behind Next.js, NestJS or tRPC. Do not hand-roll sessions, password handling, CSRF checks or token storage in an app that uses it. Read the page for the task below first, then write the code.

## Rules

<!-- noctcore-auth-rules:start -->
**Rules for code that uses @noctcore/auth**

- Call `createAuth` once, at startup, in one module, and import the result. Never call it inside a request handler.
- Close every route by default and open a route on purpose. NestJS: `AuthModule` registers `SessionGuard` globally, so mark public routes `@Public()`. Next.js: wrap actions and Route Handlers in the adapter's `action` and `route`, which need a session unless the entry says `session: 'optional'`. tRPC: there is no global guard, so build procedures on `protectedProcedure`, use `publicProcedure` only for public ones, never a bare `t.procedure`, and call `assertProceduresGuarded(router)` in a test. Do not guard only in a proxy or middleware: it can be skipped.
- Send every state-changing request through the adapter's CSRF check. Do not turn it off, and do not exempt a route to make a client work; only a route that reads no cookie, such as a webhook that verifies a signature, may be exempt.
- Never log a session id or cookie, a mailed token or code, an API key, an OAuth token, a two-factor secret or recovery code, a password or a server secret, not even in a debug line or an error message.
- Set `trustedHops` to exactly the number of proxies you run in front of the app (the NestJS and tRPC adapters also take a list of their addresses). A higher count lets the client choose its own IP.
<!-- noctcore-auth-rules:end -->

## Where to read

Every docs page is also served as Markdown: take its address, drop the trailing slash and add `.md`. Three files cover the whole site: [llms.txt](https://noctcore.github.io/auth/llms.txt) (the index), [llms-small.txt](https://noctcore.github.io/auth/llms-small.txt) (the guides without the generated API reference and the changelog) and [llms-full.txt](https://noctcore.github.io/auth/llms-full.txt) (everything).

The docs describe the current `main`. Check the version in the project's `package.json` against the [changelog](https://noctcore.github.io/auth/changelog/) before relying on an option that is not in the project's installed types.

## Task to page and kit

A kit is a whole working app: copy it out with `npx degit noctcore/auth/examples/<directory> my-app`, or read its files.

| Task | Read | Kit |
| --- | --- | --- |
| Choose the packages and stores | [Pick your stack](https://noctcore.github.io/auth/start/choose-a-stack/) | none |
| Add sign-in to a first app | [Getting started](https://noctcore.github.io/auth/start/getting-started/) | [examples/basic](https://github.com/noctcore/auth/tree/main/examples/basic) |
| Add sign-in to Next.js | [Use with Next.js](https://noctcore.github.io/auth/build/nextjs/) | [examples/nextjs-prisma](https://github.com/noctcore/auth/tree/main/examples/nextjs-prisma), [examples/nextjs-drizzle](https://github.com/noctcore/auth/tree/main/examples/nextjs-drizzle) |
| Add sign-in to NestJS | [Use with NestJS](https://noctcore.github.io/auth/build/nestjs/) | [examples/nestjs-drizzle](https://github.com/noctcore/auth/tree/main/examples/nestjs-drizzle) |
| Add sign-in to tRPC | [Use with tRPC](https://noctcore.github.io/auth/build/trpc/) | [examples/trpc-prisma](https://github.com/noctcore/auth/tree/main/examples/trpc-prisma) |
| Add OAuth | [Generic OIDC](https://noctcore.github.io/auth/build/oidc/), [Google](https://noctcore.github.io/auth/build/google/), [GitHub](https://noctcore.github.io/auth/build/github/), [Discord](https://noctcore.github.io/auth/build/discord/), [Account linking](https://noctcore.github.io/auth/learn/account-linking/) | [examples/basic](https://github.com/noctcore/auth/blob/main/examples/basic/src/routes/oauth.ts) |
| Add API keys | [API keys](https://noctcore.github.io/auth/build/api-keys/), [why they work this way](https://noctcore.github.io/auth/learn/api-keys/) | [examples/nextjs-prisma](https://github.com/noctcore/auth/blob/main/examples/nextjs-prisma/src/app/api/v1/account/route.ts), [examples/basic](https://github.com/noctcore/auth/blob/main/examples/basic/src/routes/api-keys.ts) |
| Add two-factor | [Two-factor](https://noctcore.github.io/auth/build/two-factor/), [Second factors](https://noctcore.github.io/auth/learn/second-factors/) | [examples/basic](https://github.com/noctcore/auth/blob/main/examples/basic/src/routes/two-factor.ts), [examples/nextjs-prisma](https://github.com/noctcore/auth/blob/main/examples/nextjs-prisma/src/app/account/two-factor/actions.ts) |
| Write a store adapter | [Writing a store adapter](https://noctcore.github.io/auth/build/store-adapter/) | none |
| Look up an option | [Configuration](https://noctcore.github.io/auth/reference/configuration/) | none |

If a task is not in the table, search the [index](https://noctcore.github.io/auth/llms.txt) for the page and read it before writing code.
