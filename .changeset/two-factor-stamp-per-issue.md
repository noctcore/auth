---
'@noctcore/auth': minor
---

Under `enforcementStanding: 'at-issue'`, two sign-ins in flight at once that pass one cached user object to `issueSession` (an app's own issue) no longer refuse each other with `two_factor_standing_replaced`: the plugin now matches each issue's `twoFactorStanding` stamp to the stamps computed for issues still in flight, not to the last one computed for that object. A stamp of an earlier issue that one of your hooks puts back is still refused.

Behaviour change: the stamp is now stricter. Its issue time must be spelled without leading zeros, and its keyed hash covers the user id and the `version` with their lengths, so no field boundary can shift. Stamps minted by 0.11.0 no longer verify after upgrading: those sessions read the standing live (a factor read, and for a user without a factor a user read and a policy call, on each request) until their next issue stamps them again. Nobody is signed out and no session gains access: an unverified stamp is only ever read live.

The `enforcementStanding` JSDoc now says `createAuth` can check only a session attribute schema that accepts `{}`; one that requires keys of its own has to let `twoFactorStanding` through by your own check.
