---
'@noctcore/auth': minor
---

`beforeSessionCreate` hooks now get a frozen context with frozen copies of `attributes` and `reissueOf`, and the session is minted from a copy no hook was handed.

Behaviour change: a `beforeSessionCreate` hook that writes to its context, its `attributes` or its `reissueOf` now throws a `TypeError` (in strict code, which modules are) and the issue fails, where the write used to reach the session. Set attributes in a `sessionAttributes` hook instead.

Docs: /reference/configuration/#what-the-hooks-do

Every `beforeSessionCreate` hook used to get one shared context whose `attributes` was the object the session was minted from. A hook ordered after the two-factor plugin could write `twoFactorStanding` after the plugin checked it, a hook ordered before it could swap `issue` so another issue's stamp passed, and a hook that kept a reference could write after every check. Under `enforcementStanding: 'at-issue'` each of these gave a required user a session that skipped enforcement. In the same way, a hook ordered before the plugin could backdate `reissueOf.createdAt` to get an app's own re-issue past the enrollment window, or widen the remember-me the new session carries over. The attributes are now copied after the `sessionAttributes` hooks and the schema, the hooks are shown a frozen copy, and the context's `attributes`, `reissueOf` and `issue` are typed read-only. Writing attributes in `beforeSessionCreate` was never documented; it is a check, not a place to set them.
