---
'@noctcore/auth': minor
---

Device-code login for CLIs and TVs: the `deviceCode` plugin from `@noctcore/auth/device-code` signs a device in through a browser where the user is already signed in.

Docs: /learn/device-codes/

The device starts a login and gets a device code, a user code, the verification URI, the expiry and the poll interval. The user opens the URI, types the user code and approves or denies on a screen that shows the client, the device name the device claimed, the scopes and where the login started (IP, user agent and, with `locate`, a rough location), and approving needs an explicit "I started this on my device" confirmation. The device polls and gets `authorization_pending`, `slow_down`, `access_denied`, `expired_token` or the credential: a session, or an API key through the `apiKeys` plugin, as the app chooses.

The device code is 256 random bits bound to its client and stored only as a hash; the user code is 9 characters from an alphabet without look-alikes (about 44.6 bits), stored only as an HMAC under the server secret. Codes live at most 15 minutes (10 by default) and every step is single use: the decision consumes the user code atomically, so approve and deny racing decide once, and the poll that takes the approval consumes it, so a replayed device code gets `expired_token`. Lookups and approvals are throttled per user and per IP before the code is compared, and starts per IP. Polling faster than the interval answers `slow_down` and adds 5 seconds; after 3 of those the login ends with `access_denied`. Approving needs a live, freshly authenticated session and the second factor, scopes are fixed at start and closed by default, and the credential is minted only at the poll, only while the approving session is still live, and never reaches the browser. A device session is a re-issue of the approving session, so it ends with that session's epoch and every `revokeAllSessions`; a device key follows `revokeWithSessions`.

State lives in the token store, which needs `incrementAttemptsByHash`. `@noctcore/auth/testing` adds `deviceCodeStoreConformance` for single use and the one decision; run it next to `tokenStoreConformance`. The audit log gains the `device_code.started`, `device_code.approved`, `device_code.denied`, `device_code.redeemed` and `device_code.refused` events. The basic example signs a scripted CLI in end to end.
