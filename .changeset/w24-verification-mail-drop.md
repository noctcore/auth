---
'@noctcore/auth': patch
---

`requestEmailVerification` keeps the old code or link when `background.maxPending` drops the new mail, and an error from an email change or invitation link builder no longer carries the token.

Behaviour change: `requestEmailVerification` answers before the new code or link is stored, so an error while storing it, or one thrown by `urls.verifyEmail`, is logged and the answer stays `{ sent: true }`, as at sign-up. On a runtime that freezes after the response, set `background.waitUntil`: without it the new code or link may not be stored at all, not only not mailed. An error thrown by `urls.confirmEmailChange` or `urls.revertEmailChange`, or by the `url` of `invitations`, is replaced by one such as `Error('urls.confirmEmailChange threw; no email change mail was sent')` and logged by class only.

Docs: /build/mail/#keeping-sends-alive-and-bounding-them

The code or link and its mail are now one background task (`verification mail`), as they are at sign-up and for `resendEmailVerification`: dropped, it replaces nothing and writes no `email.verification_sent` row. An invitation whose `url` throws is no longer stored either, so the next one to that address is not refused as a duplicate of an invitation nobody was mailed. The docs also say that the device-code plugin's `store` cannot be a token table with a foreign key to your users.
