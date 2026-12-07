---
'@noctcore/auth-nestjs': patch
---

`SessionCookies.csrfToken` answers 403, not 500, for a request judged as unsafe that a method override rewrote to GET.

The request passed the unsafe check as the original method, so it still gets no token and no cookie, and it is refused like the gate refuses a forgery. A request that never passed the check is still refused by the gate.
