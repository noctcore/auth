---
'@noctcore/auth': minor
---

`entraId()` in `@noctcore/auth/oauth` signs people in with Microsoft Entra ID work and school accounts, for one organisation or many.

Docs: /build/entra-id/

An app open to several organisations has no single issuer, so `oidc()` could not serve it. `entraId()` builds the issuer from each ID token's own tenant and verifies the token against it, with a key published for that issuer. `tenant` names one tenant or `organizations`, `allowedTenants` lists the ones that may sign in, and personal accounts are always refused (`tenant_not_allowed`). The account is stored under the provider id `microsoft`, the subject `<tid>:<oid>` and the issuer `https://login.microsoftonline.com`. The address links or creates an account only when the optional claim `xms_edov` is `true`, so the app registration has to request it. `authority` points it at a national cloud or a local stand-in. Attack test A219.
