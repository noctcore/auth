---
'@noctcore/auth': minor
---

New support calls: `auth.admin.sessions.list`, `revoke` and `revokeAll` for another user's sessions, and `auth.admin.sendPasswordReset` to mail a user a normal reset.

Behaviour change: `createAuth` refuses a plugin whose id is `admin`, since the core flows now hold that name. An error thrown by your `urls.resetPassword` is replaced by `Error('urls.resetPassword threw; no reset mail was sent')` and logged by class only, on a user's reset as well, so it cannot carry the token. The `Mailer failed` log line now carries the mailer error's class name only, for every mail, so a mailer error that quotes the mail cannot write a link or code into your logs.

Action needed: an `onSessionsRevoked` hook of your own that ends state for every reason it does not list will now also run for the new reason `admin`; add it to that list if support ending sessions should leave the state alone.

Docs: /build/support-tools/

The calls are admin calls: they trust their caller, so run your own role check first and never put them on a user-facing route. Each takes an `actor` (your support user's id, or a named system actor) and writes it into its audit rows as `data.actor`. `list` answers the user's live sessions by public handle, never a store key, and writes `admin.sessions_listed`. `revoke` ends the one session a handle names, marking it ended first so a re-issue of it already under way (a step-up, a password change, a device-code poll) deletes its replacement and answers `session_expired`; `revokeAll` ends every session through the epoch fence, so a sign-in racing it mints a session that never validates, and voids a pending email change. Both report to `onSessionsRevoked` with reason `admin`, so the two-factor plugin deletes the user's trusted devices and the invitations plugin deletes the invitations the user sent; neither runs `secureAccount`. `sendPasswordReset` runs the per-account work of a user's own reset request for one user id: the same link or code and rules, the `beforePasswordResetRequest` hooks and the per-account mail limit, mailed to the address the account holds, with no request meta in the mail. It waits for `mailer.send` itself, so `background.maxPending` cannot drop the mail: it answers `{ sent: true }` once `mailer.send` resolved and `{ sent: false, reason: 'mail_failed' }` when it threw, other reasons when nothing was sent, never the link, code or token, and applying the reset asks for the second factor like any reset. Attack tests A215 to A218.
