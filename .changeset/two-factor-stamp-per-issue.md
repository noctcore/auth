---
'@noctcore/auth': minor
---

The `sessionAttributes` and `beforeSessionCreate` hook contexts carry a new `issue`: an empty object made for one issue and handed to both of its hooks, so a hook can key what it computed in `sessionAttributes` on it (a `WeakMap`) and find exactly that in `beforeSessionCreate`, even with other issues of the same user in flight. Each run of the hooks gets a new one (the run before a second-factor challenge and the session after it are two). Hooks you write need no change; code that calls a hook function itself with a context object has to pass an `issue`.

Under `enforcementStanding: 'at-issue'`, the two-factor plugin now ties each `twoFactorStanding` stamp to its issue by that object instead of to the user object. Two sign-ins in flight that pass one cached user object to `issueSession` no longer refuse each other with `two_factor_standing_replaced`. A session carrying any stamp other than the one computed for its own issue is refused: one of an earlier issue, one of an issue another hook refused (even one minted in the same millisecond), and one copied from another issue still in flight.

Behaviour change: the stamp is now stricter. Its issue time must be spelled without leading zeros, and its keyed hash covers the user id and the `version` with their lengths, so no field boundary can shift. Stamps minted by 0.11.0 no longer verify after upgrading: those sessions read the standing live (a factor read, and for a user without a factor a user read and a policy call, on each request) until their next issue stamps them again. Nobody is signed out and no session gains access: an unverified stamp is only ever read live.

The `enforcementStanding` JSDoc now says `createAuth` can check only a session attribute schema that accepts `{}`; one that requires keys of its own has to let `twoFactorStanding` through by your own check.
