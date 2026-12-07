---
'@noctcore/auth': patch
---

A device login whose client you removed from `clients` can no longer be looked up or approved: both answer `forbidden` (`unknown_client`).

Before, a login started for a client that was later removed from the config could still be looked up and approved. In API key mode the approval issued a key grant and wrote its audit row, and the user was told it worked; only the poll refused. Nothing was minted on an instance with the new config, but an instance still on the old one during a rolling deploy could pay it out. Now the refusal comes after the session, the approval budgets and the code (so the try still counts and the audit row names the user), before any grant or decision is made. Denying such a login still works.

Behaviour change: `deviceCode.lookup` and `deviceCode.approve` answer `forbidden` with the reason `unknown_client` for a login whose client is no longer configured, where they used to show and approve it.

Docs: /build/device-code/
