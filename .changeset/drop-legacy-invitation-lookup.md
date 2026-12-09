---
'@noctcore/auth': patch
'@noctcore/auth-prisma': patch
---

Invitations created before 0.6.0 are no longer accepted: the keyed-hash fallback lookup is removed.

Behaviour change: an invitation created before 0.6.0 (stored under an HMAC of the server secret) now answers `invalid_token`, with `unknown_token` in the audit trail, and spends a per-IP hit like any unknown token. 0.6.0 was published on 2026-11-19 and an invitation lives at most 30 days, so the last of them expire on 2026-12-19. Revoke and invite again if you still hold one. Invitations created since 0.6.0 are stored as a plain SHA-256 and are not affected, and neither is `previousSecret`.

The comment on the `AuthInvitation` model in the shipped Prisma schema no longer says old rows are accepted. The model itself is unchanged.
