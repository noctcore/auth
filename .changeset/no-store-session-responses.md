---
'@noctcore/auth': minor
'@noctcore/auth-nestjs': minor
'@noctcore/auth-trpc': minor
'@noctcore/auth-nextjs': minor
---

Every response that sets a cookie of the library or read a session is now `Cache-Control: private, no-store` in every adapter (on the tRPC fetch adapter through `authResponseMeta`; headers your own Next.js proxy code sets afterwards are outside the adapter), and an app's own cache headers can no longer weaken it.

Behaviour change: on NestJS and the tRPC Node adapters, a response to a request that carries a session token, or that the adapter writes a cookie to, is `private, no-store` whatever the route, an interceptor, a middleware or tRPC's `responseMeta` sets; on such a response the response's `setHeader` and `appendHeader` ignore `Cache-Control`, `CDN-Cache-Control` (and every `*-CDN-Cache-Control`), `Surrogate-Control`, `X-Accel-Expires`, `Edge-Control` and `Expires`, and `writeHead` drops them. One directive of the app's `Cache-Control` is kept: a `no-transform` (which Nest's `@Sse()` and tRPC's subscription streams send, so a proxy does not buffer the events) makes the value `private, no-store, no-transform`; no other response gets it. The value the Nest token route and `ctx.auth.csrfToken()` set changes from `no-store` to `private, no-store`. A wrapped Next.js Route Handler and the presence proxy now also drop the CDN cache headers a handler set. `authResponseMeta` drops the app's cache headers on every such response, not only on one that handed out a CSRF token, and drops `Expires` too. A response with no session and no cookie keeps the app's rule, so a first visit (which is handed its pre-session and CSRF cookies) is private, and the next one is not.

Action needed: on the tRPC fetch adapter, pass `responseMeta: authResponseMeta(yours)` (or `authResponseMeta()`) to every handler; tRPC builds that response from the headers as they are, so nothing else keeps the header there.

Docs: /learn/trust-proxy-and-client-ips/#caches-in-front-of-the-app

The core exports the pieces the adapters share: `NO_STORE`, `isCacheHeader`, `markNoStore(headers)` for a fetch `Headers` and `enforceNoStore(res)` for a Node response, which holds the header until the headers go out. `appendSetCookie` now calls `enforceNoStore`, so a Node server of your own that writes cookies with it gets the same guarantee; call `enforceNoStore(res)` yourself on a response answered for a session. `NO_STORE` from `@noctcore/auth-nextjs` is now the core's constant, with the same value. What sits in front of the app (a CDN or reverse proxy that ignores the origin's headers or strips `Set-Cookie`) stays the app's configuration; the Learn page says what to set. Fastify (Nest's Fastify platform) is expected to work through the raw response the same way, but is not tested.
