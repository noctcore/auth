---
'@noctcore/auth': minor
'@noctcore/auth-prisma': minor
---

API keys for bots, scripts and CLIs: the `apiKeys` plugin from `@noctcore/auth/api-keys`, with `PrismaApiKeyStore` in `@noctcore/auth-prisma`.

Behaviour change: a password reset, an email revert and a provider link taken back after a race (`revokeWithSessions` defaults to `['email-reverted', 'password-reset', 'oauth-link-raced']`) revoke every API key of the user, so a forgotten-password reset ends CI keys too; pass the list without `'password-reset'` to keep them.

Docs: /learn/api-keys/

A key reads `<prefix>_<key id>_<secret>`. The prefix is your own name for your keys, so secret scanners can find a leaked one. The id is public, and the secret is 256 random bits stored only as its SHA-256 and shown once, in the answer to `create`.

Creating a key needs a live, freshly authenticated session and the second factor. Scopes come from your allowlist, and `permits` caps them at what the owner may do, at creation and again on every `requireScope`, so a demoted owner's keys lose what the owner lost. `isActive` is required: your check for a disabled account (the same one your own hooks use), or `'no-disabled-accounts'` when your app never disables one. Key routes must be exempt from the adapters' CSRF check, and an exempt route must never fall back to the session cookie. Every key expires (`maxTtl`, 365 days by default); a key without an expiry needs `allowNonExpiring: 'keys-never-expire'`. Keys are read only from the `Authorization` header, and a key found in the query string, the URL path or a cookie refuses the request before the failure windows, and its audit row names the key as exposed only when the whole key matches (on Node, pass `req.headersDistinct` so a doubled header is caught). Failed verifications are throttled per IP and per key id and fail closed; a full key window refuses only wrong secrets, so a public key id cannot lock its owner out. An unknown key id and a wrong secret get the same answer after the same work. Revoking takes effect on the next request. The `revokeWithSessions` reasons (an email revert by default) revoke every key of the user together with the sessions.

For a device-code login, `authorizeCreation` runs every check of `create` and returns a one-time grant tied to the approving session, which `createFromGrant` spends once, checking that session, its two-factor standing and the owner again. A refused second factor never spends the per-user create budget; those refusals have a window of their own. A `revokeWithSessions` reason through which the owner takes the account back revokes the keys in the `secureAccount` step, before and after the sessions go, and a key store failure there fails the flow. For a secret scanner's alert endpoint, `revokeLeaked` revokes a reported key only when its id and secret both match.

The core gains a `beforeSensitiveAction` hook, which the two-factor plugin answers with its step-up check (a step-up in the session or a code with the request); an app that asks its own second factor through `beforePasswordChange` should add the same check there, and the plugin warns at startup when it sees one hook without the other, and `throttle.peek`, which reads a window without counting. `@noctcore/auth/testing` adds `MemoryApiKeyStore` and `apiKeyStoreConformance`. To use the Prisma store, copy the `AuthApiKey` model from `prisma/auth.prisma` and migrate.
