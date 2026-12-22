---
'@noctcore/auth': minor
'@noctcore/auth-prisma': minor
---

`oauth({ stateStore })` keeps the states of sign-ins in progress in a token store of their own, so your token table can have a foreign key to your users.

Docs: /build/oidc/#where-the-state-is-kept

A state is stored before anyone is known, under a `userId` no account has, so a token table with the `onDelete: Cascade` relation `auth.prisma` describes refused it and no provider sign-in could start. Pass any `TokenStore` on a table without that key: `@noctcore/auth-prisma` ships the `AuthOAuthState` model for it (`new PrismaTokenStore(prisma.authOAuthState)`). Without the option nothing changes: the states stay in `stores.tokens`. The device-code plugin also files rows under ids no account has, so with such a key its `store` needs a table without it too. The purpose the states are filed under is exported as `OAUTH_STATE_PURPOSE` from `@noctcore/auth/oauth`, for a store that routes tokens by purpose, and `checkProduction` reads the new store's not for production marker.
