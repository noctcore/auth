---
'@noctcore/auth': minor
---

New `@noctcore/auth/legacy-hashes`: `migratingHasher` and verify-only bcrypt, scrypt, PBKDF2 and HMAC-pepper verifiers, so imported password hashes sign in and upgrade to Argon2id.

Docs: /build/migrating-an-app/#existing-password-hashes

`migratingHasher({ current: argon2id(), legacy: [...] })` writes with the current hasher and verifies a stored value with the first legacy verifier that recognises it exactly; `needsRehash` is then true, so the next correct sign-in stores Argon2id through the existing compare-and-set rehash. A value no verifier recognises is refused after one verify of the current hasher against its dummy hash, the same work as an unknown address.

The verifiers read bcrypt (`$2a$`, `$2b$`, `$2y$`), scrypt (passlib's PHC form, Django's, and a `<salt>:<key>` hex pair with parameters you give, as Better Auth writes it), PBKDF2 with SHA-256 or SHA-512 (passlib, PHC and Django strings) and an HMAC-peppered form of any of them. Detection is strict: one canonical spelling per value and bounded parameters. bcrypt refuses a password of 72 UTF-8 bytes or more, or with a NUL, because bcrypt cannot tell it from any password with the same first 72 bytes; those users reset. bcrypt reads cost 12 at most by default (`maxCost`) and runs in JavaScript in slices that hand the event loop back, about 0.3 s of CPU per verify at cost 12. PBKDF2 runs on native Web Crypto only: where the runtime refuses the count (Cloudflare's deployed Workers refuse more than 100,000 iterations) the hash is refused rather than computed in JavaScript. scrypt uses the runtime's native `crypto.scrypt` where there is one, else JavaScript. No new dependency. The tests run on Node, Bun, Deno and local workerd; the per-format CPU cost and the Workers limit are in the guide.

`argon2id()` and the test kit's `plainHasher()` now also have `recognises(hash)`, which `migratingHasher` needs from its current hasher; the new `RecognisingHasher` type describes it.
