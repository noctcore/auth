---
'@noctcore/auth': patch
---

An email revert that loses every race after its lockout now throws when it cannot end the account's sessions, instead of answering `email_revert_stale`.

Before, a revert refused because the old address is taken, whose password removal then lost every race, tried to end the sessions, logged a failure (a session store error or a `secureAccount` hook that threw) and still answered `invalid_token`, so the owner had no sign that the intruder's sessions might still be live. Now the `email.change_revert_failed` row is written as before (with `review: true`), the lockout stays, the revert link is still stretched to the lockout's expiry and left unspent, and then the error is thrown: the owner sees a failure and clicks the link again, which tries the removal and the revocation once more. A revert that finds the account gone after writing its lockout (a lagging replica can show that while the account still exists) now also ends the sessions and stretches the link before it answers `user_missing`.

Behaviour change: `revertEmailChange` can now throw on that stale locked-out path where it used to answer `invalid_token`; handle it like any store failure (show an error and let the owner open the link again).

Docs: /build/email-change/
