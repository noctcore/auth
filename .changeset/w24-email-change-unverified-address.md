---
'@noctcore/auth': patch
---

An email change gives its revert link, its notice and its hold only to an old address the account had verified.

Behaviour change: after a change from an address that was never verified, nothing is mailed to that address, it is not held, and the change cannot be reverted. The `email.changed` audit row then carries `revertible: false`. An app that never verifies addresses no longer has a revert.

Action needed: revert links stored by earlier versions do not say whether the old address was verified, and they keep working until they expire (7 days by default). To end them now, delete the `email-revert` and `email-reserved` token rows when you upgrade, except those of accounts with an `email-revert-lockout` row (see the limits in the email change guide).

Docs: /learn/email-change/

"Verified" is the account's `emailVerified` flag. With `emailVerification.linkWithoutSession` on, whoever opens the mailed link sets that flag, so such an address still gets the revert link. The user may change the address again at once, since no revert is pending. The flag is read again just before the link is issued, and new revert links carry a `verified` marker in their token row, so a later version can tell them apart. No schema change. Attack test A220 covers it.
