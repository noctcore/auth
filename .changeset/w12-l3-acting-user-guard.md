---
'@noctcore/auth': minor
---

The plugin context has `requireActingSession(session, { fresh? })`, the one check every shipped plugin method runs before it writes for the user of a session.

Behaviour change: `invitations.accept` with a session now reads it live: a revoked, expired, idle or hand-built session answers `session_expired` (reason `session_not_live`) once the token is found, where it used to accept. With the disabled account state, a session of a disabled account the revocation missed gets `session_expired` (reason `disabled_account`) from `apiKeys.create`, `apiKeys.authorizeCreation` and `invitations.accept` (an API key grant and an accept without a session still answer `forbidden`), and from `oauth.providerTokens`, which hands it no provider token. Such a session is refused before freshness is checked and, on a device-code approval, before the approval budgets are counted.

Docs: /build/closing-accounts/#plugins-of-your-own

`requireActingSession` reads the session live from the store, then the account's disabled state, then (with `fresh: true`) the freshness, and answers the live copy or `session_expired` (`session_not_active` or `disabled_account`) or `fresh_auth_required`. It writes no audit row. The API keys, device code, invitations, membership, OAuth and two-factor plugins now call it instead of their own checks; their other answers and audit reasons are unchanged. The methods that take a session but grant nothing keep acting for a disabled account on purpose: `apiKeys.list`, `revoke` and `revokeAll`, `deviceCode.lookup` and `deny`, `twoFactor.revokeTrustedDevices` and `status`, and `oauth.accounts`. Attack test A213 classifies every method of every plugin and fails for a session method that is neither guarded nor listed with its reason, or a guarded one that writes before the check.
