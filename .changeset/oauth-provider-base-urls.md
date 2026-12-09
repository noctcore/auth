---
'@noctcore/auth': minor
---

Point the built-in OAuth providers at another base: `baseUrl` and `apiUrl` on `github()` (GitHub Enterprise Server, test stand-ins), `baseUrl` on `discord()` and `issuer` on `google()`.

Docs: /build/github/

Each base is checked when the provider is created, on the parsed URL: `https:`, or plain `http:` only on a loopback host (`localhost`, `127.0.0.0/8` or `[::1]`), with no user name, password, query, fragment, space or control character. Anything else throws `AuthConfigError`, so a production config cannot send the code exchange or an access token over plain http. A path is kept (an Enterprise Server API lives at `/api/v3`) and trailing slashes are removed. The plugin's HTTP client calls plain http only on the exact loopback origins of the provider in hand: another provider, a discovery document or a custom provider cannot use them.

The issuer follows the base. Accounts made through an Enterprise Server or a stand-in store its base as their issuer, so they never sign in through the public provider (`issuer_changed`), a callback's `iss` must name the configured base, and a Google stand-in's ID token must carry the configured issuer exactly, without the `accounts.google.com` spelling. `github()` refuses a half-set `baseUrl` and `apiUrl` pair; the two are not checked against each other, so they must name the same instance.

With none of these options, every endpoint, issuer and API URL is the same as before. An end-to-end suite can drop its `http.fetch` rewrite of the provider hosts and set the base instead.
