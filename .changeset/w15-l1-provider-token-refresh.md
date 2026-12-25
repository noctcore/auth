---
'@noctcore/auth': minor
'@noctcore/auth-trpc': minor
---

`auth.oauth.refreshProviderTokens` refreshes a linked provider's tokens one call at a time per account, and stores a rotated refresh token before it answers.

Action needed: a `switch` or a map over `AuthErrorCode` that checks it is exhaustive (a `ResultMessages` map too) must handle the new code `oauth_reconnect_required`.

Docs: /build/oidc/#refreshing-provider-tokens

With `tokens: { cipher }` on the OAuth plugin, `refreshProviderTokens({ session, provider })` answers the kept access token while it has more than 60 seconds left (`REFRESH_SKEW_MS`), and otherwise sends the kept refresh token to the provider. A refresh takes a claim in the counter store keyed on the provider account, so two calls for one account, in one process or in several on the same counter store, make one provider call: the second waits for the claim to go and answers with what the first stored. The claim lasts twice the HTTP timeout plus 10 seconds. A provider that does not rotate keeps the refresh token it had. Only a revoked grant (`invalid_grant`, or a code the provider names, such as GitHub's `bad_refresh_token` in a 200) drops the kept tokens; the link stays and the call answers the new `oauth_reconnect_required`, which a sign-in through the provider clears by storing new tokens. Any other failure answers `oauth_failed` (reason `refresh_failed`) and keeps the tokens. The session is read live first and the link is looked up among that user's own links. Without `tokens` the call throws `AuthConfigError`.

`oidc()`, `google()`, `entraId()`, `github()` and `discord()` refresh at their token endpoints. A custom `OAuthProvider` gains an optional `refresh(input, context)`, built on the new `refreshTokens` helper (`RefreshTokensInput`, `RefreshInput`); `OAuthError` gains `tokenError`, the RFC 6749 `error` code of a refused token request (`TOKEN_ERROR_CODES`, `TokenErrorCode`). The tRPC adapter maps `oauth_reconnect_required` to `FORBIDDEN`. Attack tests A231 and A232.
