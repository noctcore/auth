---
'@noctcore/auth': minor
---

`createAuth` now refuses a cookie lifetime above 400 days from `session.absoluteTtl`, `session.rememberMeTtl`, `throttle.lockout.deviceMaxAge` and the two-factor `trustedDevices.ttl`.

Behaviour change: an app that sets one of these options above 400 days now fails to start with an `AuthConfigError` that names the option. Before, a value large enough made the cookie builders write `Max-Age` in exponent notation (`Max-Age=1e+21`), which browsers drop, so the cookie silently became a session cookie. Browsers cap `Max-Age` at 400 days anyway.

Action needed: lower any of these options that is above 400 days.

Docs: /reference/configuration/#session
