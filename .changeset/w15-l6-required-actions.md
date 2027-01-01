---
'@noctcore/auth': minor
'@noctcore/auth-drizzle': minor
'@noctcore/auth-nestjs': minor
'@noctcore/auth-nextjs': minor
'@noctcore/auth-prisma': minor
'@noctcore/auth-trpc': minor
---

`auth.accounts.requireAction` makes a user finish an action before the app opens for them (a forced password change, a verified address, your terms), confining their sessions instead of ending them.

Behaviour change: nothing changes for an app whose user store keeps no pending actions, except that a `sessionStanding` hook may now return only `twoFactor` (validation sets `pendingActions` itself, from the store, last), and the messages bundle grew from 16379 to 16904 bytes minified (its budget is raised from 16384 to 17408 bytes). With the actions mapped, a session whose account owes one is refused with `action_required` by every adapter route not marked for it and by every flow that acts for the user, the invitations and membership plugins included (they answered `session_expired` for every refusal of their session check and now pass `action_required` on). `IssuedSession` gains `pendingActions`, so code that builds one by hand must add it.

Action needed: a `switch` or a map over `AuthErrorCode` that checks it is exhaustive (a `ResultMessages` map too), or over the Next.js adapter's `RefusalCode`, must handle the new codes `action_required` and `password_unchanged`. To keep the actions, add a nullable text column to your user table and name it: `fields.pendingActions` (`pendingActions String?`) on Prisma, `columns.pendingActions` with `authPendingActionsColumns()` on Drizzle. Existing rows read as no action.

Docs: /build/required-actions/

`auth.accounts.requireAction({ userId, action, actor?, meta? })` adds an action and `clearAction` takes one off; `pendingActions(userId)` lists them for a support page. The built-in actions clear themselves: `change-password` when `changePassword` writes a new password, `verify-email` when the address is verified. An app's own action (lowercase words joined by hyphens, at most 64 characters, such as `accept-terms`) clears only through `clearAction`, from what the server recorded. Both calls audit (`account.action_required`, `account.action_cleared`) with the action and the actor, `self` for a built-in action the user finished and `breach-check` for the breach check; an app may not name either. A store write that throws is read back, and one that landed goes on as if the store had answered.

Validation reads the actions from the user store on every request (with the disabled state in one read when the store has `findAccountState`) and attaches them as `session.pendingActions`, so an action set while a session is live confines it from its next request, in every process, and no session is ended. Every sign-in answers with them in `session.pendingActions`. The NestJS guard lets such a session reach only a route marked `@PendingAction(...actions)` (or `'*'`), the tRPC middlewares only a procedure whose meta `pendingActions` names one (an open subscription ends when it is revalidated), and the Next.js guards only an entry with `allowActions`; everything else answers `action_required` (403, FORBIDDEN on tRPC). A mark opens nothing else, and a name that is not an action name throws `AuthConfigError` at startup. `describeRoutes` lists each Nest route's marks.

In the core, `requireActingSession` refuses such a session, so no API key (a grant redeemed after the action included), address change, second factor change, step-up proof, provider link, device approval, invitation or membership change goes through; revoking another device or every other one, a password change the account does not owe and a verification it does not owe are refused too, and `requireFreshAuth(session, { action? })` passes only for the action a route serves. Signing out, listing the sessions, `revokeAll`, re-authentication (its new session stays confined) and the plugin methods that only read or take away stay open. Keys made before the action keep working.

A forced password change (`change-password` pending) asks for the current password, refuses the current one again with the new result code `password_unchanged` (typed the same, in another Unicode form, or one the stored hash accepts anyway), ends every other session, and only then clears the action. A password reset does not clear it. With `password.breachCheckAtLogin`, the new `password.requireChangeOnBreach` requires `change-password` of an account whose password the check at login finds breached, on every such login.

`UserStore` gains the optional `findPendingActions`, `addPendingAction` and `removePendingAction` (all three or none, checked by `createAuth`) and `AccountState.pendingActions`, and the user store conformance suite checks them (sorted names, concurrent adds and removals of one action and of different ones, soft-deleted and tombstoned users). The memory, Prisma and Drizzle user stores have them: Prisma as a compare-and-set on the column, tried again when another write changed it first (a write conflict, P2034, counts as a lost try), Drizzle as one `UPDATE`. Attack tests A233 to A240.
