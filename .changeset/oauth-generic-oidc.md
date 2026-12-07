---
'@noctcore/auth': minor
'@noctcore/auth-prisma': minor
'@noctcore/auth-trpc': minor
---

Sign-in and account linking through identity providers: a new `@noctcore/auth/oauth` plugin with generic OpenID Connect, and a Prisma store for provider accounts.

Behaviour change: `UserStore.create` may now be called with `passwordHash: null`, for an account made by a provider sign-in. A user store of your own must accept it when you use the OAuth plugin; the Prisma store already does with a nullable column.

Action needed: to use the plugin with Prisma, copy the `AuthProviderAccount` and `AuthProviderAccountOwner` models from `@noctcore/auth-prisma/prisma/auth.prisma` and migrate. Apps that do not use the plugin need nothing.

Docs: /build/oidc/

`oauth({ store, providers })` adds `authorize`, `authorizeLink`, `callback`, `unlink`, `accounts` and `providerTokens` under `auth.oauth`, and no routes. `oidc({ issuer, clientId, redirectUri })` connects any OpenID Connect provider: discovery over https with a timeout, a size cap and a bounded cache, an exact issuer match, PKCE S256 on every flow, a single-use state in a `__Host-` cookie, and ID tokens verified against the key set (signature, `iss`, `aud`, `exp` and the nonce; `RS256` only by default). Named providers implement the same `OAuthProvider` interface, including ones without an ID token.

Accounts are keyed on the provider's subject. A provider sign-in links to an existing account only when the provider vouches for the address, the account's own address is verified and it has no second factor; an unvouched address neither links nor creates an account. Linking from a session needs fresh authentication, and a passwordless account cannot unlink its last provider. Provider tokens are kept only when you pass a `SecretCipher`. See [Account linking](/auth/learn/account-linking/).

The core gains what the plugin signs in through: the `secondFactorActive` hook (the two-factor plugin answers it), the `oauth` session issue path, `refuseBeforeChallenge` on the plugin context, the public codes `oauth_failed`, `oauth_link_required`, `oauth_account_in_use` and `last_sign_in_method` (mapped by the tRPC adapter), and the `oauth.*` audit events. `@noctcore/auth-prisma` adds `PrismaProviderAccountStore`, and `@noctcore/auth/testing` adds `MemoryProviderAccountStore` and `providerAccountStoreConformance` for your own store. The plugin's OAuth client library is bundled, so the package still has no runtime dependencies.
