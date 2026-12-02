---
'@noctcore/auth-nestjs': minor
---

Add `csrfGate(app)`, the module's CSRF check as plain Express middleware for `main.ts`. Nest runs middleware after Express's body parsers, so `CsrfMiddleware` refused a forged unsafe request only after its body was read (up to the parser cap), and one over the cap was answered 413 by the parser. Mounted with `app.use(csrfGate(app))` after `NestFactory.create` and before `app.listen`, the gate runs the same checks with the module's resolved options ahead of the parsers, and answers a refusal with the same 403 before anything reads the body. A request it lets through is marked on the request object, so `CsrfMiddleware` hands it on without a second check or a second CSRF token. The middleware stays on every route, so an app without the gate is checked as before. On an app without `AuthModule`, `csrfGate` throws an `AuthConfigError` where it is mounted.
