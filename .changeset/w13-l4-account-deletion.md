---
'@noctcore/auth': minor
'@noctcore/auth-prisma': minor
'@noctcore/auth-drizzle': minor
'@noctcore/auth-redis': minor
---

Delete an account across every store, by support (`auth.accounts.delete`) or by its owner (`auth.accounts.requestDeletion`), with an optional grace period and cancel link.

Behaviour change: accepting an invitation whose inviter no longer exists is refused with `invalid_token` (reason `inviter_deleted`) and the invitation is withdrawn, also with `recheckInviter: false`; with the inviter check on, the reason was `inviter_not_allowed` before. Support's `accounts.disable` and `accounts.enable` now also void a pending deletion's cancel link. `beforeSensitiveAction` hooks can see the new action `account_delete`, and `onSessionsRevoked` hooks the new reason `account-deleted`.

Action needed: a `switch` over `AuthMailEvent['type']` or `AuthEventType` that checks it is exhaustive must handle the new `account-deletion-requested` mail and the `account.deletion_*` and `account.deleted` events. A custom user store needs `deleteUser`, a custom membership store `listByUser` and a custom invitation store `deleteByEmail` before your app calls the new deletion flows (they throw `AuthConfigError` without them, and write nothing). No schema migration is needed: the shipped Prisma, Drizzle and Redis stores add these methods on the tables and keys they already have.

Docs: /build/account-deletion/

An erasure closes the account, ends its sessions through the epoch fence, deletes every link and code, lets each plugin delete what it keeps (`onAccountDeleted`: memberships, invitations sent and received, API keys, provider links, the second factor, recovery codes and trusted devices), and deletes the user row last, so a failed step leaves a closed account and a repeat finishes. The membership plugin refuses to delete the last admin of a scope (`last_admin`) unless the app passes a decision for it: give the role to another member, or delete the scope. With `accounts.deletion.tombstone` the row is kept soft-deleted with its address replaced by a keyed hash. `account.deleted` carries a keyed pseudonym of the user id (`accounts.auditPseudonym`) for apps that pseudonymise their audit trail. The new Learn page, Erasure and audit trails, explains the order and the audit retention choices. Attack tests A222 to A228.
