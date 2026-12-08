---
'@noctcore/auth': patch
---

Text a database cannot hold (a NUL or a lone UTF-16 surrogate) is now refused before a store write, so a device name with a lone surrogate no longer makes device start throw on PostgreSQL.

Behaviour change: device start answers `invalid_device_name` for a device name with a lone surrogate; API key create answers `invalid_name` for such a name; invitations answer `invalid_scope` or `invalid_payload`, membership answers `invalid_target` or `invalid_role`, and OAuth unlink answers `not_linked` for such a scope, payload, user id, role or provider id. A custom `email.normalize` whose output holds a lone surrogate, a fullwidth at (U+FF20) or a small commercial at (U+FE6B) is refused like the built-in policies refuse them.

PostgreSQL refuses a lone surrogate or a NUL inside `jsonb`, and a NUL in any text, so such a value that reached a write threw instead of being refused: device start did, from a request that needs no session. A user agent is kept as sent, with each NUL or lone surrogate read as U+FFFD, in the session row and in the device login. API key revoke and invitation revoke answer as for an unknown id. A device login's key name and user agent are cut to length without splitting a surrogate pair.
