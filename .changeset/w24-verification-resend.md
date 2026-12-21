---
'@noctcore/auth': minor
'@noctcore/auth-trpc': minor
---

`auth.resendEmailVerification` mails a new verification code or link to an address with no session, after sign-up or from a link that expired, with the same answer for every address.

Docs: /learn/email-verification/

`requestEmailVerification` still needs a session and is unchanged. The new call takes `{ email, captchaToken?, meta }` and answers `ok` for an unknown, a verified, a disabled and an unverified address alike, with the lookup and the mail off the response path. It is limited by two new doors: `email-verification-resend` (10 a minute per client IP, answered as `rate_limited`) and `email-verification-address` (3 an hour per address from every client, never answered). A new mail replaces the one before, as every resend does. With `captcha` configured it is checked under the door `email-verification`, so a widget used with `checkAction` needs that action. It writes the new audit events `email.verification_requested` and `email.verification_request_ignored`; a sink that lists every event type needs both. `@noctcore/auth-trpc` exports `resendEmailVerificationInput`. Attack tests A003 and A004 cover it.
