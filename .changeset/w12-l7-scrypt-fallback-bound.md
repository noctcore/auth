---
'@noctcore/auth': minor
---

The scrypt verifier now reports that it computes in JavaScript once the native `node:crypto` scrypt has failed at run time.

Behaviour change: after a native scrypt failure at run time, a sign-in on an imported scrypt hash that finds no free place is answered `rate_limited` (with `retryAfterSeconds`) before its attempt is counted, where it used to wait; nothing changes where the native scrypt works.

`scryptVerifier().runsOnJavaScript` was true only where the runtime has no native scrypt, so a native scrypt that failed at run time (a runtime that caps its memory below the verifier's bound) sent every later sign-in through the unbounded run path: its JavaScript fallback waited without limit and was never refused. From the first failure in a module instance (a bundle holding two copies of the package has two), the verifier says `runsOnJavaScript` is true for every scrypt hash and no longer tries the native scrypt, so later sign-ins take a place through `admit` before their attempt is counted and are answered `rate_limited` past `maxQueuedVerifies` or `maxVerifiesPerAccount`, as bcrypt's are. The verifies already started when the first failure is seen were admitted as native, so their JavaScript fallback still waits without limit and is never refused; a restart tries the native scrypt again.
