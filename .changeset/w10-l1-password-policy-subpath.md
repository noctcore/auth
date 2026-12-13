---
'@noctcore/auth': minor
---

Added the `@noctcore/auth/password-policy` subpath export for browser clients that only need the password policy check.

Docs: /learn/passwords/#check-length-not-composition

The subpath exports `checkPasswordPolicy`, `DEFAULT_PASSWORD_POLICY`, `normalizePassword`, `PasswordPolicy` and `PasswordPolicyVerdict` in ESM and CommonJS with declarations, without pulling in any server modules or Node built-ins. The root `@noctcore/auth` entry continues to export the same names.
