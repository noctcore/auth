---
'@noctcore/auth-nextjs': patch
'@noctcore/auth': patch
---

An API key route now refuses a scope the API keys plugin does not list, and reads `apiKey` from its own options only.

Action needed: none. Defining `route(handler, { apiKey: { scope } })` with a scope outside the plugin's `scopes` now throws an `AuthConfigError` where it is defined; before, it answered `403` on every request. The scope is copied once at definition, so changing the options object afterwards changes nothing, and an `apiKey` or session option that only exists on `Object.prototype` is no longer read, so a polluted prototype cannot turn a plain route into a key route. `auth.apiKeys` gains a read-only `allowedScopes` list that the route checks against.
