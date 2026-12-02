---
'@noctcore/auth': minor
---

`auth.reauthenticate` now reports the session it ends to the `onSessionsRevoked` hooks, with the new reason `reauthenticate` (added to `RevocationReason`), and writes a `session.revoked` audit event with the same reason. Both happen right after the revoke, whether or not the reissue then succeeds.

Behaviour change: the `onSessionsRevoked` hooks now run on every reauthentication, with the old session's id and handle. The built-in plugins treat a step-up as one session replaced by a fresh one, so the invitations plugin keeps pending invitations and the two-factor plugin keeps trusted devices, as they do for `revoke-one`. Check your own hooks, and any third-party plugin's: a hook that deletes data for every reason it does not list (a keep-list of reasons, say) will now run on every reauthentication, so add `reauthenticate` to that list. Apps that closed sockets by hand after `reauthenticate` can drop that code. A hook that throws is logged and still cannot fail the step-up.
