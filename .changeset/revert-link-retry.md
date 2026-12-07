---
'@noctcore/auth': patch
---

An email revert that failed in a `secureAccount` step can now be retried with the same unspent link, which runs every securing step again.

Before, the first run had already moved the address back, so the retry was refused with `email_revert_address_moved` and whatever the failed step should have removed (a provider link, an API key) stayed. Now a run that fails after moving the address back leaves a marker under its link, and the retry removes the password again, revokes every session, runs the `secureAccount` hooks before and after, voids the pending tokens, and is spent only once all of that passes. A retried revert removes any password set since the failed run, the owner's included, and the owner resets it again from the restored address: a reset link the intruder asked for may have outlived the failed run, and nothing tells their password from the owner's. The marker expires with the link, a run whose address write committed and then threw leaves one too, and a retry that fails again keeps the marker it found. A link without the marker, on an account moved back by hand, is still refused.

Docs: /learn/email-change/
