---
'@noctcore/auth': patch
---

A value that is not a session now gets `session_expired` from the plugin methods that threw a TypeError or answered `forbidden` for it.

The value is null, a string, or an object whose `id` or `userId` is not a string. The answer is `session_expired` (reason `session_not_active`), with no audit row naming a user, from `invitations.create`, `invitations.list`, `invitations.revoke`, `membership.add`, `membership.changeRole`, `membership.remove`, `oauth.accounts`, `oauth.providerTokens`, `twoFactor.disable`, `twoFactor.regenerateRecoveryCodes`, `apiKeys.list`, `apiKeys.revoke` and `apiKeys.revokeAll`.
