---
'@noctcore/auth': minor
'@noctcore/auth-prisma': minor
---

Invitations created before 0.6.0 are no longer accepted: the keyed-hash fallback lookup is removed.

Behaviour change: an invitation created before 0.6.0 (stored under an HMAC of the server secret) now answers `invalid_token`, with `unknown_token` in the audit trail, and spends a per-IP hit like any unknown token. An invitation lives at most 30 days from the day it was created, so an app that upgraded to 0.6 on release (2026-11-19) has none left after 2026-12-19. An app still on 0.5.x that upgrades straight to this release loses its pending pre-0.6 invitations at deploy.

Action needed: revoke and invite again for every invitation created before 0.6.0 that is still pending. `previousSecret` no longer covers them: the 0.7.0 notes said it would, and it does not. Invitations created since 0.6.0 are stored as a plain SHA-256 and are not affected.

The comment on the `AuthInvitation` model in the shipped Prisma schema no longer says old rows are accepted. The model itself is unchanged.
