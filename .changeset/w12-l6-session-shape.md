---
'@noctcore/auth': patch
---

A value that is not a session now gets `session_expired` from fourteen more plugin methods, with no audit row naming a user.

The reason is `session_not_active`, as the other methods that take a session already answer. The value is null, a string, or an object whose `id` or `userId` is not a string. The methods are `invitations.create`, `invitations.list`, `invitations.revoke`, `invitations.accept`, `membership.add`, `membership.changeRole`, `membership.remove`, `oauth.accounts`, `oauth.providerTokens`, `twoFactor.disable`, `twoFactor.regenerateRecoveryCodes`, `apiKeys.list`, `apiKeys.revoke` and `apiKeys.revokeAll`. `invitations.accept` answers it after the token and domain checks, as for a session that is not live.

Behaviour change: these methods used to throw a TypeError, answer `forbidden`, or answer `session_expired` with reason `session_not_live` or `user_missing` and an audit row naming the value's `userId` (`invitations.accept` wrote that row as `invitation.refused`). An app that passes the session it read from the store is not affected.
