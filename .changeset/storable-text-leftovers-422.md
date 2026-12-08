---
'@noctcore/auth': patch
---

A membership `invalid_target` audit row and the password reset job's user agent now replace a lone surrogate or NUL with U+FFFD, so a JSON audit sink or job queue does not throw on them.

The membership refusal row for a scope or target id the plugin cannot store carried that text as sent, so an app's jsonb audit sink could throw and lose the row. `requestPasswordReset` handed `meta.userAgent` to `passwordReset.enqueue` unchanged; it now goes through the same replacement as session rows and device logins, and a valid emoji is left as sent. The docs list the `invalid_scope`, `invalid_payload` and `invalid_target` refusals and say a device name with a lone surrogate is refused.
