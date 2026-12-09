---
'@noctcore/auth': minor
'@noctcore/auth-trpc': minor
---

Add the `email_unverified` public code for OAuth linking from an unverified account, and export `OAuthFlows` and `oauthFlows(auth)` from `@noctcore/auth/oauth`.

Behaviour change: `auth.oauth.authorizeLink` and the OAuth link callback now answer `email_unverified` instead of `forbidden` when the signed-in account's own address is not verified.

Action needed: `AuthErrorCode` gains `email_unverified`, so exhaustive `Record<AuthErrorCode, ...>` maps and `never` switches need an entry for it, status maps that fall back for unknown codes should map `email_unverified` like `forbidden` (`403`), and clients matching `forbidden` for this refusal should match `email_unverified`. `auth.oauth` is now typed through `OAuthFlows` with `readonly` members, so code assigning to a property on `auth.oauth` (such as `auth.oauth.callback = ...`) no longer compiles.

Docs: /learn/account-linking/

Both `authorizeLink` and the callback half of a link flow run for a signed-in user with a fresh live session, so telling the caller their own address is unverified leaks no third-party account state and lets a UI prompt them to confirm their address. The `oauth.link_refused` audit row (reason `email_unverified`) is unchanged. Accepting an invitation for an unverified account keeps answering `forbidden`, because `acceptWithoutSession` runs without a session and must not become an enumeration oracle. `@noctcore/auth-trpc` maps `email_unverified` to `FORBIDDEN` in `AUTH_ERROR_TRPC_CODES`.

`@noctcore/auth/oauth` also exports the `OAuthFlows<A>` and `OAuthCapableAuth<A>` types and the `oauthFlows(auth)` accessor. Apps that install `oauth()` conditionally (for example when provider credentials are optional at startup) can read `oauthFlows(auth)` as `OAuthFlows<A> | null` with session attributes preserved and no type cast.
