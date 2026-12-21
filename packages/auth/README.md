> **Warning:** early 0.x releases are not meant for production apps yet. The API may have breaking changes between minor versions until 1.0.

# @noctcore/auth

The framework-free core of [noctcore auth](https://github.com/noctcore/auth): sessions, password hashing, one-time tokens, throttling and flows over storage interfaces you implement or take from the adapter packages.

```sh
bun add @noctcore/auth @node-rs/argon2
# or: npm install @noctcore/auth @node-rs/argon2
```

`@node-rs/argon2` is an optional peer dependency, needed only for the Argon2id hasher in `@noctcore/auth/argon2`. The stores come from [`@noctcore/auth-prisma`](https://github.com/noctcore/auth/tree/main/packages/auth-prisma), [`@noctcore/auth-drizzle`](https://github.com/noctcore/auth/tree/main/packages/auth-drizzle) and [`@noctcore/auth-redis`](https://github.com/noctcore/auth/tree/main/packages/auth-redis), or from your own adapters.

```ts
import { createAuth, pwnedPasswords } from '@noctcore/auth';
import { argon2id } from '@noctcore/auth/argon2';

const auth = createAuth({
  stores: { users, tokens, sessions, counters },
  password: { hasher: argon2id(), breachCheck: pwnedPasswords() },
  secret: process.env.AUTH_SECRET!, // 32 bytes or more
  urls: { resetPassword: (token) => `https://app.example/reset-password#${token}` },
  mailer, // sends verification codes, reset links and lock notices
});

const result = await auth.login({ email, password, meta });
```

A second factor is a plugin: `twoFactor` from `@noctcore/auth/two-factor` adds TOTP, recovery codes, trusted devices and step-up, with its flows under `auth.twoFactor`. Its TOTP secrets (and the OAuth plugin's provider tokens, when kept) are encrypted by a `SecretCipher`: `aesGcmCipher` from `@noctcore/auth/cipher` is a tested AES-256-GCM one on WebCrypto that binds each ciphertext to its user and rotates keys by key id.

Users moving from another system keep their password hashes: `migratingHasher` from `@noctcore/auth/legacy-hashes` writes Argon2id and reads imported bcrypt, scrypt and PBKDF2 hashes (and an HMAC-peppered form of any of them) through verify-only verifiers, and the next sign-in rewrites each one as Argon2id.

Membership guards are a plugin too: `membership` from `@noctcore/auth/membership` refuses acting on yourself and demoting or removing the last admin of a scope (decided atomically by the store), reads the acting user's role from the store on every call, and, with `revokeSessionsOnChange` on, revokes a member's sessions on an attempted role change or removal (including one the store refuses), with its flows under `auth.membership`.

Invitations are a plugin as well: `invitations` from `@noctcore/auth/invitations` mails a single-use link bound to an address, lets its verified owner accept into their account or create one, never issues a session that skips a second factor, and refuses to start without the app's `authorize` check, with its flows under `auth.invitations`.

API keys are a plugin too: `apiKeys` from `@noctcore/auth/api-keys` creates machine credentials (`<prefix>_<key id>_<secret>`, the secret shown once and stored only as a SHA-256) with scopes from your allowlist and a required expiry, reads them only from the `Authorization` header, caps every use at the owner's current permissions, and needs a fresh session and the second factor to create one, with its flows under `auth.apiKeys`.

Sign-in through an identity provider is a plugin: `oauth` from `@noctcore/auth/oauth`, with `oidc()` for any OpenID Connect provider and `google()`, `entraId()` (Microsoft Entra ID), `github()` and `discord()` with their vouching rules built in. The identity is the provider and its subject, an existing account is linked only when the provider vouches for the address and the account has no second factor, and linking or unlinking from inside a session needs fresh authentication, with its flows under `auth.oauth` (or `oauthFlows(auth)` returning `OAuthFlows | null` when the plugin is installed conditionally). Its store is the provider account store of `auth-prisma` or `auth-drizzle`.

A device-code login is a plugin: `deviceCode` from `@noctcore/auth/device-code` lets a CLI sign in through the browser. The user types a code that is counted before it is compared, a signed-in user approves it, and the credential (a session, or an API key through the API keys plugin) is minted at the one poll that receives it, with its flows under `auth.deviceCode`.

`email.domainPolicy` denies domains (or allows only yours) at every door that brings an address in: sign-up, an email change, invitations and a first OAuth sign-in, answered with one neutral code before anything is looked up. A list of disposable mail domains ships separately as `@noctcore/auth/disposable-domains`, so the core stays small and nothing is fetched at runtime. The list is the [disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains) blocklist, dedicated to the public domain under [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/); its commit, date and count are in `disposableDomainsSource` and in the header of the shipped file.

Flows return results instead of throwing HTTP errors, and your app keeps its own routes. A response that sets a session or CSRF cookie, or answers for a session, must never be cached: `appendSetCookie` and `enforceNoStore(res)` keep a Node response `Cache-Control: private, no-store` over any cache header set later, and `markNoStore(headers)` does the same to a fetch `Headers`. The root README has a complete wiring example and the list of modules.

- [Root README](https://github.com/noctcore/auth#readme)
- [Docs](https://noctcore.github.io/auth/)
