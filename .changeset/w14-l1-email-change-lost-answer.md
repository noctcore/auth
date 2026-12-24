---
'@noctcore/auth': minor
---

An email change, a verification, a password reset or change and a sign-up (plain or by invitation) whose store write committed but threw now read the account back and finish.

Behaviour change: when the address write of an email change confirm throws and the account then holds the new address, the confirm answers as on success, with the `email-changed` mail to the old address, the `email.changed` event, every session ended and a new session; when the read back fails too, every session of the account is ended and a verified old address is mailed its revert link before the confirm rejects with the store's error. A verification whose mark throws does the same: a landed mark ends every session, writes `email.verified` and answers as on success, and a failed read back ends every session before the error is thrown. A password reset or change whose write throws while the account holds the new hash answers as on success, with the `password.reset` or `password.changed` event and the mail. `auth.register` and the invitation `register` whose user store `create` throws after the account holding this sign-up's password hash was written go on with that account (hooks, `register.created`, the verification mail, or the invitation's membership and session) instead of rejecting; a taken address and a new one that answer make the same store calls as before.

Docs: /learn/email-change/

Before, each of these flows stopped at the throw: an email change left the address moved with the owner's sessions live, no mail with the revert link and no audit row, while the stored link that nobody received blocked the next change; a verification could leave a squatter's session live. Attack tests A229 (the email change) and A230 (the verification).
