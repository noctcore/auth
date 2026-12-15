---
'@noctcore/auth': patch
---

`verifyEmailCode` now refuses in `emailVerification.kind: 'link'` mode like an unknown code, and no longer spends attempts on the mailed link.

Behaviour change: in `link` mode a wrong code no longer counts against the link's attempt budget, so a client with a session can no longer remove the user's verification link by guessing codes. A code was never accepted in this mode. In `link` mode the `email.verification_failed` audit event for a wrong code also changes: its reason is now `unknown` with no `userId` (it was `mismatch` or `exhausted` with the user's id); the public result stays `invalid_token`.
