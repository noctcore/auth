---
'@noctcore/auth': minor
---

`auth.reauthenticate` now reports the session it ends to the `onSessionsRevoked` hooks, with the new reason `reauthenticate` (added to `RevocationReason`), right after the revoke and whether or not the reissue then succeeds.

Behaviour change: the `onSessionsRevoked` hooks now run on every reauthentication, with the old session's id and handle. Apps that closed sockets or dropped caches by hand after `reauthenticate` can drop that code; a hook that switches on `reason` should handle the new value. A hook that throws is logged and still cannot fail the step-up.
