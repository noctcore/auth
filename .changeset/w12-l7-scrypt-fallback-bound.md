---
'@noctcore/auth': minor
---

The scrypt verifier now reports that it computes in JavaScript once the native `node:crypto` scrypt has failed at run time.

Behaviour change: an imported scrypt account, once the native scrypt has failed in this copy of the package (or for a hash whose parameters the native scrypt always refuses), takes a place under the bound on legacy verifies: a sign-in that finds none is answered `rate_limited` (with `retryAfterSeconds`) before its attempt is counted, where it used to wait. Nothing changes for a hash the native scrypt computes.

`scryptVerifier().runsOnJavaScript` was true only where the runtime has no native scrypt, so a native scrypt that failed at run time sent every later sign-in through the unbounded run path: its JavaScript fallback waited without limit and was never refused. Now a hash whose parameters OpenSSL always refuses (N must be below 2^(16r), so `ln=16,r=1` is one) takes a place from the start and never sets anything. A failure on parameters the native scrypt should accept (for example a memory cap below the verifier's bound) sets a flag for the module instance (a bundle holding two copies of the package has two): the verifier says `runsOnJavaScript` is true for every scrypt hash, no longer tries the native scrypt, and logs one warning naming N, r and p (never the hash, password or user) when `createAuth` was given a logger. Later sign-ins take a place through `admit` and are answered `rate_limited` past `maxQueuedVerifies` or `maxVerifiesPerAccount`, as bcrypt's are. Sign-ins admitted before the first failure (their verify may start after it) were admitted as native, so their JavaScript fallback still waits without limit and is never refused; a restart tries the native scrypt again.
