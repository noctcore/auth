---
'@noctcore/auth': minor
---

Google, GitHub and Discord providers for the OAuth plugin: `google()`, `github()` and `discord()` from `@noctcore/auth/oauth`, each on the plugin's state, PKCE S256, `redirect_uri` and linking rules.

Action needed: an `OAuthHttp` you build yourself (a test double for a provider of your own) adds `getJsonList`, which reads a JSON array under the same rules as `getJson`. Apps that use the client the plugin hands a provider need nothing.

Docs: /build/oidc/#named-providers

Each named provider supplies only its endpoints and who signed in; the plugin's checks run on top, unchanged, so no provider can skip or loosen them. `google()` is the OpenID Connect provider at `https://accounts.google.com`: the ID token is verified as for `oidc()`, the subject is its `sub`, and the address links only when `email_verified` is `true`. Both issuer spellings Google documents in ID tokens are accepted, each exactly (`verifyIdToken` gains `issuerAliases` for that). `github()` has no ID token: the subject is the numeric user id from `/user`, and the address comes only from the primary entry of `/user/emails` (scope `user:email`), vouched only when that entry is verified; the profile address and a verified address that is not the primary one are never used. `discord()` takes the user id from `/users/@me` and vouches for the address only when `verified` is `true`, and requires `iss=https://discord.com` on every callback. An `iss` on a GitHub callback must be `https://github.com`.

The providers do not limit Google sign-in to one Workspace domain (`hd`), do not reach GitHub Enterprise hosts, and do not refresh provider tokens. Each provider has a setup page (app registration, scopes, the redirect URI): [Google](/auth/build/google/), [GitHub](/auth/build/github/), [Discord](/auth/build/discord/). The attack suite adds three tests for the named providers: an unvouched address at each provider, a changed provider address, and an identity keyed on the address or the login instead of the provider id.
