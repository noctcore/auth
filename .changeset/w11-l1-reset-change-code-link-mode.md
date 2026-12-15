---
'@noctcore/auth': patch
---

`verifyPasswordResetCode` and `confirmEmailChangeCode` now refuse in `link` mode like an unknown code, and no longer spend attempts on the mailed link.

Behaviour change: with `passwordReset.kind: 'link'` (the default) or `emailChange.kind: 'link'`, a wrong code no longer counts against the link's attempt budget, so anyone who knows an address (password reset needs no session) or holds the account's session (email change) can no longer remove the mailed link by guessing codes. A code was never accepted in these modes. The audit event for a wrong code also changes in `link` mode: `password.reset_code_failed` now carries reason `unknown` with no `userId` (it was `mismatch` or `exhausted` with the user's id), and `email.change_failed` carries reason `email_change_unknown` with no `userId` (it was `email_change_mismatch` or `email_change_exhausted` with the user's id). The public result stays `invalid_token`; its reason string follows (`reset_code_unknown`, `email_change_unknown`).
