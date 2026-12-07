---
'@noctcore/auth-drizzle': patch
---

A burst of session creates for one user no longer fails on the lock timeout, and the migration check accepts an E string ending in an escaped backslash.

A create whose wait for the user's epoch row times out (SQLSTATE 55P03) is tried once more, since its transaction rolled back and wrote nothing, and the default limits are now 5 seconds for a lock wait and 10 seconds for a statement (the statement limit stays above the lock limit, because a lock wait counts toward its statement). Explicit `transaction` limits are kept as given.

The migration check no longer refuses an `E'...'` string that ends in an escaped backslash, and its refusal of a plain string with a backslash before a quote now suggests that form (`E'C:\\temp\\'`) or `--allow`, instead of doubling the quote, which does not help there.

Docs: /build/drizzle/
