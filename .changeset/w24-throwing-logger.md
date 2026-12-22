---
'@noctcore/auth': patch
---

A `logger` that throws or rejects no longer fails a flow or ends the process while an audit sink, a mailer or a background task is failing: its error is ignored.
