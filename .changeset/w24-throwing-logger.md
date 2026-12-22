---
'@noctcore/auth': patch
---

A `logger` that throws or rejects no longer fails a flow or ends the process while an audit sink, a mailer or a background task is failing: its error is ignored.

The same holds for the `logger` of `adoptLegacySessions`, of the captcha and breach checks, and for the logger the PBKDF2 and scrypt verifiers get.
