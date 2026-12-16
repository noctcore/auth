---
'@noctcore/auth': patch
---

A value that is not a session now gets `session_expired` from fourteen more plugin methods, with a refusal row that names no user.

The reason is `session_not_active`, as the other methods that take a session already answer. The value is a string, or an object whose `id` or `userId` is not a string, and for every method but `invitations.accept` also `null` or `undefined`. The methods are `invitations.create`, `invitations.list`, `invitations.revoke`, `invitations.accept`, `membership.add`, `membership.changeRole`, `membership.remove`, `oauth.accounts`, `oauth.providerTokens`, `twoFactor.disable`, `twoFactor.regenerateRecoveryCodes`, `apiKeys.list`, `apiKeys.revoke` and `apiKeys.revokeAll`; each writes its own refusal row (`invitation.refused`, `membership.refused`, `oauth.failed`, `two_factor.refused` or `api_key.refused`) without a `userId`.

On `invitations.accept` only `null` means no session. It answers this after the token and domain checks, as for a session that is not live; with `acceptWithoutSession` on, `undefined`, an empty string or `0` used to accept onto the account holding the invited address, and now gets `session_expired` too.

Behaviour change: these methods used to throw a TypeError, answer `forbidden`, or answer `session_expired` with reason `session_not_live` or `user_missing` and an audit row naming the value's `userId`. An app that passes the session it read from the store, or `null` for no session, is not affected.
