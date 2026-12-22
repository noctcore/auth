---
'@noctcore/auth': patch
---

A mail dropped by `background.maxPending` no longer voids an older reset or email change code or blocks an invite, and the mail with an email change's revert link is never dropped.

Behaviour change: `requestEmailChange` answers before the code or link is stored, so an error while storing it, or one thrown by `urls.confirmEmailChange`, is logged and no longer thrown. On a runtime that freezes after the response, set `background.waitUntil`: without it the code or link may not be stored. `invitations.create` answers `rate_limited` (reason `invitation_mail_dropped`) and stores nothing when the queue has no room for its mail. A second confirm of an email change that runs beside another one of the same account answers `rate_limited` (reason `email_change_in_progress`), so it cannot void the revert link of the first. A dropped reset mail writes no `password.reset_issued` row. The background tasks `mail email-change-confirm` and `mail email-change-in-use` are now both `mail email-change`.

Docs: /build/mail/#keeping-sends-alive-and-bounding-them

Plugins get `context.storeAndMail`, which stores something and mails it in one background task, so a dropped task stores nothing either. The claim that keeps confirms apart lives in the counter store and lapses after a minute. Attack test A221 covers the revert link.
