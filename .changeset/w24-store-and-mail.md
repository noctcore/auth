---
'@noctcore/auth': minor
---

Plugins get `context.storeAndMail`, which stores something and mails it in one background task, so a mail dropped by `background.maxPending` stores nothing either.

Action needed: only if you wrote a test double of `PluginContext` by hand. Add `storeAndMail` to it, or it no longer typechecks, and a plugin that calls the method (the invitations plugin does) fails against it.

Docs: /build/mail/#keeping-sends-alive-and-bounding-them

It answers `handed-over`, `nothing-to-mail` (your `store` answered null) or `dropped`, typed as `StoreAndMailOutcome`, and rejects with the error of your `store`. `context.mail` is unchanged and stays the call for a mail that stores nothing first.
