---
'@noctcore/auth-nestjs': minor
---

`@noctcore/auth-nestjs` is now ES module only: the CommonJS build and its `.d.cts` declarations are gone.

Behaviour change: the package no longer has a `require` export condition and ships no `.cjs` file. `require('@noctcore/auth-nestjs')` works only on a Node version that can `require` an ES module; otherwise load it with `await import('@noctcore/auth-nestjs')`, or stay on the previous version. The CommonJS declarations imported `@nestjs/common` and `@nestjs/core`, which NestJS 12 ships as ES modules only, and that fails under TypeScript `node16` module resolution. The peer range stays `>=11.0.0 <13`.
