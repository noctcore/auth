---
'@noctcore/auth': patch
---

`verifyEmailCode` now refuses in `emailVerification.kind: 'link'` mode like an unknown code, and no longer spends attempts on the mailed link.

Behaviour change: in `link` mode a wrong code no longer counts against the link's attempt budget, so a client with a session can no longer remove the user's verification link by guessing codes. A code was never accepted in this mode.
