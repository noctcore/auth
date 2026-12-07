---
'@noctcore/auth': patch
---

An email revert that failed in a `secureAccount` step can now be retried with the same unspent link, which runs every securing step again.

Before, the first run had already moved the address back, so the retry was refused with `email_revert_address_moved` and whatever the failed step should have removed (a provider link, an API key) stayed. Now an unspent revert link that finds the account at the address it restores removes the password again, revokes every session, runs the `secureAccount` hooks before and after, voids the pending tokens, and is spent only once all of that passes. Every other refusal stays.

Docs: /learn/email-change/
