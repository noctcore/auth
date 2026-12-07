---
'@noctcore/auth': patch
---

New `csrfOriginAllowed` export: the Origin and `Sec-Fetch-Site` part of the CSRF verdict, now the one check both `csrfRequestAllowed` and the tRPC WebSocket upgrade run.

Docs: /reference/configuration/#for-adapter-authors-the-csrf-layer

No answer changes: every request the HTTP verdict and the upgrade check refused before is refused now, and every one they let through still passes. Before, the WebSocket upgrade combined the core's Origin and `Sec-Fetch-Site` checks in its own copy of the HTTP rule, so a later change to that rule would not have reached the socket. The function takes a `policy` for a request with no `Origin` header (refused by default; `allowMissingOrigin` for a socket opened by a native client), and `Origin: null` is refused under either policy.
