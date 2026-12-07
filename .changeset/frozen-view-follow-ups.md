---
'@noctcore/auth': minor
---

The frozen user and session views read a store's objects more carefully: credential getters are pinned, a field that throws refuses before anything is written, shared plain data counts as deep as its deepest path, and a refused sign-up names the account it left.

Behaviour change: session attributes holding one plain object on both a shallow and a deep path are now refused at issue (`session_too_deep`, answered `invalid_credentials` on a password login) when its deepest level, counted from the deep path, is beyond 64 levels. The JSON session stores write such an object out on every path, so before this the session was minted and then revoked on its first validation with an `onSessionValidate` or `sessionStanding` hook. An email verification whose stored user has a field whose getter throws is now refused (`verification_user_not_readable`, audited as `email.verification_failed` with `user_not_readable`) before the address is marked verified and before any session is revoked, where it used to throw after both.

Action needed: keep session attributes to plain data without the same object nested at very different depths, or flatten it.

Docs: /reference/configuration/#what-the-hooks-do

The user handed to the hooks after a login, a password reset request or a password change now reads each own field once on the store's object and pins the answer, so a getter that reads a hidden field, a private class field or the password hash answers as it does on your object, where it used to run against a copy and answer `undefined` or refuse the sign-in as `user_not_readable`. A getter that throws still refuses the user. The invitation sign-up takes the frozen view of the created user before it reads anything else on it, so a field that throws refuses the sign-up (`user_not_readable`) instead of throwing after the invitation is spent. A sign-up refused after the store created the account now carries the account's `userId` in its log line and its `register.refused` audit row, when the id reads as text.
