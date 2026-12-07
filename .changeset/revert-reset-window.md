---
'@noctcore/auth': patch
---

An email revert now voids the account's reset links before the write that removes the password, so a reset link redeemed mid-revert can no longer set a password the revert reports as removed.

Before, a revert (a first run or a retry of the same link) moved the address back and removed the password, then ended the sessions and ran the `secureAccount` hooks, and only then voided the reset, verification and change tokens. A reset link redeemed in that window wrote a new password after the clear, and the revert still answered ok. On a retry this let an intruder who still held a reset link from a failed run's sweep keep a password on the recovered account. Every run now voids those tokens before its address write as well as after the revocation, so the reset is refused with the usual dead-link answer. A sweep that fails before the write stops the run there, and the unspent link runs it again.

Docs: /learn/email-change/
