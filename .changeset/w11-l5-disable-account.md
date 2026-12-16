---
'@noctcore/auth': minor
'@noctcore/auth-prisma': minor
'@noctcore/auth-drizzle': minor
'@noctcore/auth-trpc': minor
---

`auth.accounts.disable`, `enable` and `status` close an account for now and open it again, ending every session, link, code, key and trusted device it holds.

Behaviour change: `MemoryUserStore` from `@noctcore/auth/testing` now has the disabled state, so with it every sign-in and every validated request makes one more user store read, and a test that counts store calls sees `findDisabled`. `createAuth` refuses a user store that has some but not all of `findDisabled`, `disableAccount` and `enableAccount`, and an `accounts.revealDisabled` that is not `true` or `false`, or is `true` without the disabled state.

Action needed: `AuthErrorCode` has a new code, `account_disabled`. A map with an entry for every code (a `Record<AuthErrorCode, string>` of messages or statuses) needs one for it to typecheck.

Docs: /build/closing-accounts/

The disabled state is three nullable columns in the user store: when, the app's reason code and who. The Prisma store turns it on with `fields.disabledAt`, the Drizzle store with `columns.disabledAt` (`authDisabledColumns()` adds the columns); both are off unless named, so nothing changes for an app that does not migrate. A store of your own adds the three methods and runs the user store conformance cases, which include ten concurrent disables and the mint fence.

`disable` writes the state, then ends every session through the epoch fence (reason `account-disabled`), voids the account's reset, verification and email change links and codes and an open second-factor challenge, and runs the new `onAccountDisabled` hooks: the API keys plugin revokes every key, the OAuth plugin drops stored provider tokens and keeps the links, the two-factor plugin deletes trusted devices and a pending enrolment, and the invitations plugin deletes the invitations the account sent. Every issue reads the epoch before the disabled state, so a sign-in racing the disable is fenced at mint. A step that fails does not stop the others; the call then throws `AccountStepError` naming them and is safe to repeat, and a repeat writes another `account.disabled` row marked `repeat`, so a closed account never ends up without one. `enable` voids the links again and restores nothing.

Every flow refuses a disabled account: login, reauthentication, password change, the reset request (no mail, the same answer), the reset link, code and ticket, email verification, email change, session validation (which ends a session left behind), invitations (accepted by the account or sent by it), API keys, device-code approvals, and OAuth sign-in, linking and unlinking, which write no provider tokens or links for it. Login answers it like a wrong password, with the same work and lockout counting, unless `accounts.revealDisabled` is on; then an account with a second factor gets its challenge like any other, and the answer is `account_disabled` only once the second factor proved correct. The tRPC adapter maps `account_disabled` to `FORBIDDEN`. The reason and the actor go to the `account.disabled` audit row only.
