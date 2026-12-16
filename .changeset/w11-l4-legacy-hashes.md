---
'@noctcore/auth': minor
---

New `@noctcore/auth/legacy-hashes`: `migratingHasher` and verify-only bcrypt, scrypt, PBKDF2 and HMAC-pepper verifiers, so imported password hashes sign in and upgrade to Argon2id.

Docs: /build/migrating-an-app/#existing-password-hashes

`migratingHasher({ current: argon2id(), legacy: [...] })` writes with the current hasher and verifies a stored value with the first legacy verifier that recognises it exactly; `needsRehash` is then true, so the next correct sign-in stores Argon2id through the existing compare-and-set rehash. A value no verifier recognises is refused after one verify of the current hasher against its dummy hash, the same work as an unknown address.

The verifiers read bcrypt (`$2a$`, `$2b$`, `$2y$`), scrypt (passlib's PHC form, Django's, and a `<salt>:<key>` hex pair with parameters you give, as Better Auth writes it), PBKDF2 with SHA-256 or SHA-512 (passlib, PHC and Django strings) and an HMAC-peppered form of any of them. Detection is strict: one canonical spelling per value and bounded parameters. bcrypt refuses a password over 72 UTF-8 bytes or with a NUL instead of verifying its first 72 bytes. All of it is plain JavaScript or Web Crypto (scrypt uses the runtime's native `crypto.scrypt` where there is one), with no new dependency, and runs on Node, Bun, Deno and workerd.

`argon2id()` and the test kit's `plainHasher()` now also have `recognises(hash)`, which `migratingHasher` needs from its current hasher; the new `RecognisingHasher` type describes it.
