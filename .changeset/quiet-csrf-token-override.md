---
'@noctcore/auth-nestjs': patch
---

`SessionCookies.csrfToken` answers 403, not 500, for a request that passed the unsafe check and that a method override rewrote to GET.

The request passed the unsafe check as the original method, so it still gets no token and no cookie, and it is refused like the gate refuses a forgery, with `Cache-Control: no-store`. A request that never passed the check is still refused by the gate. An exempt path runs no check, so a rewritten request there keeps the setup error.
