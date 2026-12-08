---
'@noctcore/auth-nextjs': minor
---

API key routes: `route(handler, { apiKey: { scope } })` serves a script, a CLI or a bot that sends an API key in the `Authorization` header and no `Origin`.

Such a route skips the Origin and CSRF check and reads no session: it never calls `readSessionToken`, `readDeviceToken` or `validateRequest`, sets no cookie and hands out no CSRF token, so a cookie gets a request nothing there. The key is checked by the API keys plugin's own `verify` and then `requireScope` for the route's scope, so the plugin's rules hold (the header only, the expiry, the failure windows, `permits` for the owner now). A request with both a session cookie and a key acts for the key's owner. Every method needs the key. The body gets `{ apiKey, meta }`: the verified key (which `auth.apiKeys.requireScope` takes for further scopes) and the request meta, with no session writer.

A refusal carries the plugin's public code alone, never the reason: `401 invalid_token` with `WWW-Authenticate: Bearer`, `403 forbidden`, `429 rate_limited` with `Retry-After`, or `500 internal` when a store throws (logged by the error's name only). Every response is `Cache-Control: private, no-store`, as on the other routes.

Defining one throws an `AuthConfigError` when `scope` is missing or empty, when `session`, `csrf`, `role`, `freshAuth` or `allowEnrollment` sits beside `apiKey`, or when `createAuth` has no `apiKeys` plugin; `apiKey` on a Server Action throws too. Without `apiKey`, `route()` behaves as before.

The new exported types are `ApiKeyContext`, `ApiKeyRouteOptions`, `ApiKeyRefusalCode` and `NextApiKeyFlows`. `NextAuthCore` gains an optional `apiKeys` (any `createAuth` result fits, with or without the plugin), and `EntryOptions` an `apiKey?: undefined`, so the compiler refuses the mixed options.
