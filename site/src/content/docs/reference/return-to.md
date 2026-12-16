---
title: Return locations
description: safeReturnTo and returnToCheck in the core, @ReturnTo in the NestJS adapter and returnToInput in the tRPC adapter, with their options and what each returns.
---

A return location is where the browser goes after a sign-in, a sign-out, a verification or a provider callback, from a `returnTo` or `next` parameter. Passed on as it came, it is an open redirect; [Open redirects](/auth/learn/open-redirects/) explains the attack and every shape the check refuses. The package adds no routes, so these helpers are what your routes call before they redirect.

## `safeReturnTo(value, options)`

From `@noctcore/auth`. Returns a string, never throws for the value:

- `value` when it is a path on `options.origin` (one leading `/`), normalised, with its query and fragment;
- the path of `value` when it is an absolute `http` or `https` URL on `options.origin`;
- the parsed, normalised URL (lower-case scheme and host, default port dropped) when `value` is an absolute `http` or `https` URL on an origin in `options.allow`;
- `options.fallback` for anything else: a refused value, `null`, `undefined`, a number, an array.

The value is refused when it is longer than 1024 characters. That limit is on the input: the returned target can be longer, because the parser percent-encodes spaces and characters outside ASCII.

```ts
import { safeReturnTo } from '@noctcore/auth';

const to = safeReturnTo(url.searchParams.get('returnTo'), {
  origin: 'https://app.example',
  fallback: '/account',
});
```

## `returnToCheck(options)`

From `@noctcore/auth`. Checks the options once and returns `(value: unknown) => string`, the same check as `safeReturnTo`. Build it at startup so a bad option fails there.

## Options (`ReturnToOptions`)

| Option     | Default  | What it does |
| ---------- | -------- | ------------ |
| `origin`   | required | The app's own origin from config, such as `https://app.example`: `http` or `https`, with no path, query, fragment or user info. Never the request's `Host` or `X-Forwarded-Host`. |
| `allow`    | none     | Other origins an absolute URL may name, exactly: scheme, host and port, each a plain origin like `origin`. |
| `fallback` | required | Where a refused or missing value goes: a path on `origin` or a URL on an `allow` origin. It must pass the check itself. |

A bad option throws an `AuthConfigError` that does not repeat the value.

## NestJS: `@ReturnTo(options)`

From `@noctcore/auth-nestjs`. A parameter decorator that reads the query parameter `options.param` (default `returnTo`) from the raw request URL, under Express or Fastify, and gives the handler the checked value. A missing or repeated parameter gives the fallback. The options are those of `safeReturnTo` plus `param`, and are checked when the decorator is applied.

```ts
@Public()
@Get('auth/done')
done(@ReturnTo({ origin: APP_ORIGIN, fallback: '/account' }) to: string, @Res() res: Response) {
  res.redirect(302, to);
}
```

## tRPC: `returnToInput(options)`

From `@noctcore/auth-trpc`. A Zod schema for a field of a procedure's input. Its input type is `string | null | undefined`; its output is the checked value. Anything the check refuses, and any value of another type, parses to the fallback instead of an input error, so the value is never echoed in an error. The options are checked when the schema is built.

```ts
signIn: publicProcedure
  .input(z.object({ email, password, returnTo: returnToInput({ origin: APP_ORIGIN, fallback: '/account' }) }))
  .mutation(({ input }) => ({ redirect: input.returnTo })),
```

## The OAuth plugin

The plugin's `returnTo` option (`allowed` and `fallback`, see [Configuration](/auth/reference/configuration/)) is applied after the same check in its paths-only form: an absolute URL is never kept there, and the fragment is dropped before the path is stored with the flow.
