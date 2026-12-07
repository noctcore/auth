---
'@noctcore/auth': patch
---

An email revert that failed in a `secureAccount` step can now be retried with the same unspent link, which runs every securing step again.

Before, the first run had already moved the address back, so the retry was refused with `email_revert_address_moved` and whatever the failed step should have removed (a provider link, an API key) stayed. Now a run that fails after moving the address back leaves a marker under its link, and the retry removes the password again, revokes every session, runs the `secureAccount` hooks before and after, voids the pending tokens, and is spent only once all of that passes. If a password was set since, the retry still runs every securing step but keeps that password and mails the restored address with `passwordKept`: it may be the owner's or, if a reset link outlived the failed run, the intruder's. The marker expires with the link, and a run whose address write committed and then threw leaves one too. A link without the marker, on an account moved back by hand, is still refused.

Docs: /learn/email-change/
