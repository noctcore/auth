---
'@noctcore/auth': patch
---

An email change gives its revert link, its notice and its hold only to an old address the account had verified.

Behaviour change: after a change from an address that was never verified, nothing is mailed to that address, it is not held, and the change cannot be reverted. The `email.changed` audit row then carries `revertible: false`. An app that never verifies addresses no longer has a revert.

Docs: /learn/email-change/

An unverified address proves nothing about who reads its mailbox, so it no longer gets a say over the account. The user may change the address again at once, since no revert is pending. A revert therefore only ever restores an address that was verified before the change. Revert links stored by earlier versions do not record whether the address was verified, so they cannot be told apart and work until they expire (7 days by default); the email change guide says how to end them early. Attack test A220 covers it.
