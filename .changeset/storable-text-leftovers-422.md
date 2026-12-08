---
'@noctcore/auth': patch
---

A membership `invalid_target` audit row and the password reset job's user agent now replace a lone surrogate or NUL with U+FFFD, so a JSON audit sink or job queue does not throw on them.

The membership refusal row for a scope or target id the plugin cannot store carried that text as sent, so an app's jsonb audit sink could throw and lose the row. `requestPasswordReset` handed `meta.userAgent` to `passwordReset.enqueue` unchanged; it now goes through the same replacement as session rows and device logins, and a valid emoji is left as sent. The docs list the `invalid_scope`, `invalid_payload` and `invalid_target` refusals and say a device name with a lone surrogate is refused.

A scope or user id that is not a string is still refused with a typed `invalid_target` failure, never an exception, and its audit row records it as `[non-string]`. A non-string user agent is left out of the reset job.

A non-string user agent in a hand-built request meta is stored as an empty one by sessions and device logins, as it is in the reset job, instead of throwing.
