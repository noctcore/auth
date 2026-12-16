---
'@noctcore/auth': minor
---

Cookie lifetimes from config are capped at 400 days: three options are refused above it at startup, and a persistent session cookie's `Max-Age` stops there.

`createAuth` now refuses `session.rememberMeTtl` and `throttle.lockout.deviceMaxAge` above 400 days, and `twoFactor()` refuses a `trustedDevices.ttl` above 400 days. A persistent session cookie's `Max-Age` now stops at 400 days even when `session.absoluteTtl` is longer; the session itself still lasts `absoluteTtl` on the server.

Behaviour change: an app that sets one of the three refused options above 400 days now fails to start with an `AuthConfigError` that names the option. Before, a value large enough made the cookie builders write `Max-Age` in exponent notation (`Max-Age=1e+21`), which browsers drop, so the cookie silently became a session cookie. `session.absoluteTtl` is not refused, because it reaches a cookie only when the session cookie is persistent without "remember me"; there the cookie is capped instead.

Action needed: lower any of the three refused options that is above 400 days.

Docs: /reference/configuration/#session
