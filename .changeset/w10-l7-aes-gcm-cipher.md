---
'@noctcore/auth': minor
---

Added `aesGcmCipher` on the new server-only subpath `@noctcore/auth/cipher`: a tested AES-256-GCM `SecretCipher` for TOTP secrets and provider tokens.

Docs: /build/two-factor/#the-store-and-the-cipher

It runs on WebCrypto (Node 22 and later, Bun, Deno, edge runtimes) with no new dependency. Every encryption draws a fresh 96-bit IV; every field of the context the plugins pass, the format version and the key id are bound as associated data, so a ciphertext moved to another user, provider, subject or field does not decrypt. The output is `v1.<key id>.<payload>`: new rows use the `current` key and any listed key decrypts, so keys rotate without re-encrypting. Keys are checked when the cipher is built (exactly 32 bytes, as bytes or canonical base64 or base64url text, no repeated or obviously non-random material) and never appear in an error. A secret whose ciphertext would pass the 64 KiB decrypt limit is refused at encrypt. Every refused ciphertext rejects with the same `SecretCipherError`.

The example kits and the Two-factor guide now use it instead of a hand-written cipher. An app that copied the guide's earlier cipher keeps it working as before; its ciphertexts are in another format, so read them with the old function and write them again with `aesGcmCipher` (the guide shows how).
