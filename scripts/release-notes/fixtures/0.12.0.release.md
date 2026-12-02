> [!WARNING]
> Early 0.x releases are not meant for production apps yet. The API may have breaking changes before 1.0.

Every package is released at 0.12.0, and they are meant to be upgraded together: `@noctcore/auth`, `@noctcore/auth-nestjs`, `@noctcore/auth-prisma`, `@noctcore/auth-redis`, `@noctcore/auth-trpc`.

### Behaviour changes and actions needed

- `@noctcore/auth`: `auth.reauthenticate` now reports the session it ends to the `onSessionsRevoked` hooks, with the new reason `reauthenticate` (added to `RevocationReason`), and writes a `session.revoked` audit event with the same reason. ([#247](https://github.com/noctcore/auth/pull/247))

  **Behaviour change:** the `onSessionsRevoked` hooks now run on every reauthentication, with the old session's id and handle. The built-in plugins treat a step-up as one session replaced by a fresh one, so the invitations plugin keeps pending invitations and the two-factor plugin keeps trusted devices, as they do for `revoke-one`. Check your own hooks, and any third-party plugin's: a hook that deletes data for every reason it does not list (a keep-list of reasons, say) will now run on every reauthentication, so add `reauthenticate` to that list. Apps that closed sockets by hand after `reauthenticate` can drop that code. A hook that throws is logged and still cannot fail the step-up.

  <details><summary>Details</summary>

  `auth.reauthenticate` now reports the session it ends to the `onSessionsRevoked` hooks, with the new reason `reauthenticate` (added to `RevocationReason`), and writes a `session.revoked` audit event with the same reason. Both happen right after the revoke, whether or not the reissue then succeeds.

  </details>

- `@noctcore/auth`: The `sessionAttributes` and `beforeSessionCreate` hook contexts carry a new `issue`: an empty object made for one issue and handed to both of its hooks, so a hook can key what it computed in `sessionAttributes` on it (a `WeakMap`) and find exactly that in `beforeSessionCreate`, even with other issues of the same user in flight. ([#249](https://github.com/noctcore/auth/pull/249))

  **Behaviour change:** the stamp is now stricter. Its issue time must be spelled without leading zeros, and its keyed hash covers the user id and the `version` with their lengths, so no field boundary can shift. A user id or `version` that is not well-formed text (a lone surrogate, which UTF-8 turns into U+FFFD, so two such ids could share one hash) gets no stamp, and its sessions are always read live. Stamps minted by 0.11.0 no longer verify after upgrading: those sessions read the standing live (a factor read, and for a user without a factor a user read and a policy call, on each request) until their next issue stamps them again. Nobody is signed out and no session gains access: an unverified stamp is only ever read live.

  <details><summary>Details</summary>

  The `sessionAttributes` and `beforeSessionCreate` hook contexts carry a new `issue`: an empty object made for one issue and handed to both of its hooks, so a hook can key what it computed in `sessionAttributes` on it (a `WeakMap`) and find exactly that in `beforeSessionCreate`, even with other issues of the same user in flight. Each run of the hooks gets a new one (the run before a second-factor challenge and the session after it are two). Hooks you write need no change; code that calls a hook function itself with a context object has to pass an `issue`.

  Under `enforcementStanding: 'at-issue'`, the two-factor plugin now ties each `twoFactorStanding` stamp to its issue by that object instead of to the user object. Two sign-ins in flight that pass one cached user object to `issueSession` no longer refuse each other with `two_factor_standing_replaced`. A stamp the plugin did not compute for this issue is refused when it arrives through `sessionAttributes`: one of an earlier issue, one of an issue another hook refused (even one minted in the same millisecond), and one copied from another issue still in flight. The `beforeSessionCreate` context is shared by every hook, so a hook that replaces `issue`, or writes the attributes after the plugin's check, can still get a stamp through; that gap is tracked in [#253](https://github.com/noctcore/auth/issues/253).

  The `enforcementStanding` JSDoc now says `createAuth` can check only a session attribute schema that accepts `{}`; one that requires keys of its own has to let `twoFactorStanding` through by your own check.

  </details>

### New

- `@noctcore/auth-nestjs`: Add `csrfGate(app)`, the module's CSRF check as plain Express middleware for `main.ts`. ([#248](https://github.com/noctcore/auth/pull/248))

  <details><summary>Details</summary>

  Add `csrfGate(app)`, the module's CSRF check as plain Express middleware for `main.ts`. Nest runs middleware after Express's body parsers, so `CsrfMiddleware` refused a forged unsafe request only after its body was read (up to the parser cap), and one over the cap was answered 413 by the parser. Mounted with `app.use(csrfGate(app))` after `NestFactory.create` and before `app.listen`, the gate runs the same checks with the module's resolved options ahead of the parsers, and answers a refusal with the same 403 before anything reads the body. A request it lets through is marked on the request object, so `CsrfMiddleware` hands it on without a second check or a second CSRF token. The mark records the method it was judged under: a safe request that a middleware after the gate rewrites to an unsafe method (a method override) is judged again in full by `CsrfMiddleware`, and refused by the guard if nothing judged it. The middleware stays on every route, so an app without the gate is checked as before. On an app without `AuthModule`, `csrfGate` throws an `AuthConfigError` where it is mounted.

  </details>

- `@noctcore/auth-trpc`: New `createAuthContext(...).ws(opts)` for tRPC's WebSocket adapter (`applyWSSHandler`, `getWSConnectionHandler`). ([#251](https://github.com/noctcore/auth/pull/251))

  <details><summary>Details</summary>

  New `createAuthContext(...).ws(opts)` for tRPC's WebSocket adapter (`applyWSSHandler`, `getWSConnectionHandler`). The upgrade must pass the same `Origin` allowlist and `Sec-Fetch-Site` checks as an HTTP mutation (`csrf.allowedOrigins`, `csrf.crossSiteOrigins`, `csrf.allowSameSite`), or the whole connection is refused with `forbidden` before anything reads the session: a WebSocket has no CORS, so a page on another origin could otherwise read every answer (cross-site WebSocket hijacking). A missing `Origin` is refused unless the new `webSocket: { allowMissingOrigin: true }` option is set, and `Origin: null` is always refused. A request that is not a WebSocket upgrade is refused with an `AuthConfigError`. No cookie is handed out on a socket: `ctx.auth.csrfToken()` and `writesCookies` procedures refuse with an `AuthConfigError` saying why. Every adapter middleware that reads the session validates the upgrade's session token again on each call, touching by the `touch` rule, and hands the procedure the session and user as they are now, so a sign-out, a password change or a revocation refuses the next call on an open socket with `session_expired` while the socket stays open; a running subscription ends at its next event check. `node(opts)` still refuses the socket, now pointing at `ws`. New exported types: `WebSocketOptions`, `WsContextInput`.

  </details>

The full history is on the [changelog page](https://noctcore.github.io/auth/changelog/) and in [CHANGELOG.md](https://github.com/noctcore/auth/blob/main/CHANGELOG.md).
