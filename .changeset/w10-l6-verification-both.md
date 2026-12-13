---
'@noctcore/auth': minor
---

`emailVerification.kind: 'both'` mails a code and a link in one verification mail; either one verifies, and spending one spends the other.

Behaviour change: the `verify-email` mail event type (`VerifyEmailMail`) is now a stricter union, so code that builds these events itself (test fixtures, template previews, wrapper mailers) must set `code`, `url` or both; an event with neither, or with `code: string | undefined`, no longer compiles, while code that only reads `event.code` and `event.url` is unaffected. The `email.verification_sent` audit event's `data.kind` can now be `'both'`. A plugin that stores token data under the field `paired-code-hmac` through `tokens` is now refused, and the startup errors for `emailVerification.kind` and `linkWithoutSession` name `'both'` as well.

Docs: /learn/email-verification/

The code and the link are one stored token: filed under the link's SHA-256 with the code's HMAC in its data, so one atomic consume spends both and of a code and a link sent together exactly one verifies. The code keeps its attempt budget (running out of it ends the link too) and nothing the link does adds to it; a resend replaces both; both expire together, 15 minutes by default, the code's lifetime. The code is checked as with `code`, in the signed-in session, and the link as with `link`, `linkWithoutSession` included. `both` needs `urls.verifyEmail`. The `verify-email` mail then carries `code` and `url` together; its type, now exported as `VerifyEmailMail`, is a union of the three shapes, so a mail in `code` mode never has a `url` and one in `link` mode never a `code`. `code` and `link` behave as before.
