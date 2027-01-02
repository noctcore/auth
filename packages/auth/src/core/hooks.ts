/**
 * The seams. Hooks let an app (tenancy, membership, portal accounts) and a
 * plugin (two-factor, invitations) add refusals and session attributes to the
 * core flows. A hook can only ADD a refusal or an attribute: no hook can skip a
 * core check, because the core runs its checks before and after the hooks
 * regardless of what they return.
 *
 * Plugins add flows (functions), never HTTP endpoints. The app's router calls
 * `auth.<pluginId>.<flow>(...)`.
 */
import type { AccountExportSections } from '../ports/account-export';
import type { AuthUser, StoredSession } from '../ports/stores';
import type { AuthErrorCode } from '../shared/errors';
import type { RequestMeta } from '../shared/meta';

/** A hook's refusal. The `code` reaches the client; the `reason` only the audit row. */
export interface Refusal {
  readonly refuse: true;
  readonly code: AuthErrorCode;
  readonly reason: string;
}

/**
 * Refuse from a hook. On the login seam leave `code` at its default: a refusal
 * after a correct password (membership ended, account disabled) must read like
 * a wrong password to someone who does not hold the password.
 */
export function refuse(reason: string, code: AuthErrorCode = 'invalid_credentials'): Refusal {
  return { refuse: true, code, reason };
}

export type HookResult = void | undefined | Refusal;
type MaybePromise<T> = T | Promise<T>;

/** How a session came to be issued. Hooks can treat each path differently. */
export type IssueVia =
  | 'password'
  | 'register'
  | 'second-factor'
  | 'password-change'
  | 'email-verified'
  | 'email-changed'
  | 'revoke-others'
  | 'reauthenticate'
  /** The OAuth plugin's sign-in through an identity provider. */
  | 'oauth'
  /** The device-code plugin's session for a CLI, a re-issue of the approving session. */
  | 'device-code'
  | (string & {});

export type RevocationReason =
  | 'logout'
  | 'revoke-one'
  | 'revoke-others'
  | 'revoke-all'
  | 'password-reset'
  | 'password-change'
  /** A step-up ended the caller's session before issuing a fresh one. */
  | 'reauthenticate'
  | 'email-verified'
  | 'email-changed'
  | 'email-reverted'
  | 'evicted'
  /** The opt-in permanent lockout tier locked the account. */
  | 'locked-permanently'
  /** The two-factor plugin's sweep: a factor is required, the grace window is over and none is set up. */
  | 'two-factor-required'
  /** `auth.accounts.disable` closed the account. */
  | 'account-disabled'
  /** Your support staff ended the sessions: `auth.admin.sessions.revoke` or `revokeAll`. */
  | 'admin'
  /** `auth.accounts.delete` (or a deletion the user asked for) is erasing the account. */
  | 'account-deleted'
  | (string & {});

/**
 * The audit reason of anything refused because `auth.accounts.disable`
 * closed the account. Never a client code: the client gets the answer of a
 * wrong password, a spent link or an ended session.
 */
export const DISABLED_REASON = 'disabled_account';

/**
 * The audit reason of a session refused because its user is no longer live:
 * deleted, kept as a tombstone, or soft-deleted. Never a client code.
 */
export const DELETED_REASON = 'deleted_account';

/**
 * The audit reason of anything refused because the account owes an action
 * (`auth.accounts.requireAction`): the client gets `action_required`.
 */
export const ACTIONS_PENDING_REASON = 'actions_pending';

/** The disabled reason of an account whose owner asked to delete it and whose grace period runs. */
export const DELETION_REQUESTED_REASON = 'deletion_requested';

/**
 * The disabled reason of an account an erasure is under way on: the erasure
 * takes the state over with it, and only finishing the erasure ends it.
 */
export const DELETION_REASON = 'deletion';

/** The revocation reason `auth.accounts.disable` reports to `onSessionsRevoked`. */
export const ACCOUNT_DISABLED_REVOCATION = 'account-disabled';

/** The revocation reason `auth.admin.sessions.revoke` and `revokeAll` report to `onSessionsRevoked`. */
export const ADMIN_REVOCATION = 'admin';

/** The revocation reason the erasure of an account reports to `onSessionsRevoked`. */
export const ACCOUNT_DELETED_REVOCATION = 'account-deleted';

/**
 * What the app decided for a scope where the account being deleted is the
 * last member with an admin role: `transfer` gives the deleted member's role
 * to `to` (a member of the scope) first; `delete-scope` removes every member
 * of the scope, for an app that deletes the scope itself.
 */
export type ScopeDecision =
  { readonly action: 'transfer'; readonly to: string } | { readonly action: 'delete-scope' };

/** The scope decisions of one deletion, by scope id. */
export type ScopeDecisions = ReadonlyMap<string, ScopeDecision>;

/**
 * The revocations through which the owner takes an account back or locks it
 * down: the ones `secureAccount` runs for.
 */
export type SecuringReason = 'password-reset' | 'email-reverted' | 'password-change' | 'revoke-all';

const SECURING_REASONS: ReadonlySet<string> = new Set<SecuringReason>([
  'password-reset',
  'email-reverted',
  'password-change',
  'revoke-all',
]);

/** Whether a revocation is one `secureAccount` runs for. */
export function isSecuringReason(reason: string): reason is SecuringReason {
  return SECURING_REASONS.has(reason);
}

/**
 * Where a session stands on the two-factor plugin's enforcement, on this
 * request. Computed live on every validation, never stored.
 */
export type TwoFactorStanding =
  /**
   * A factor is required and not set up yet, but the grace window is open:
   * the session works as usual. Remind the user before `graceEndsAt` (ms
   * since the epoch).
   */
  | { readonly state: 'grace'; readonly graceEndsAt: number }
  /**
   * A factor is required, none is set up and the grace window is over (or
   * the app's policy failed): the session may reach only the routes marked
   * for enrollment. Everything else answers `two_factor_enrollment_required`.
   */
  | { readonly state: 'enrollment-only' };

/**
 * Where a validated session stands on this request: what `sessionStanding`
 * hooks add (`twoFactor`), and the account's pending actions, which the
 * core reads from the user store itself (a hook's `pendingActions` is not
 * read).
 */
export interface SessionStanding {
  readonly twoFactor?: TwoFactorStanding;
  /**
   * The actions the account must finish first (`auth.accounts.requireAction`),
   * sorted; set only when at least one is pending. Read from the user store
   * on every validation, never stored in the session, so an action required
   * while the session is live confines it from its next request. The
   * adapters then let it reach only the routes marked for one of them;
   * everything else answers `action_required`.
   */
  readonly pendingActions?: readonly string[];
}

/** A session `validateRequest` accepted, with its standing on this request. */
export type ValidatedSession<A> = StoredSession<A> & SessionStanding;

/** What a `passwordResetRequirements` hook says applying a reset will ask for. */
export interface PasswordResetRequirements {
  /** `resetPassword` will refuse without a `secondFactor` for this user. */
  readonly secondFactor?: boolean;
}

export interface AuthHooks<U extends AuthUser, A> {
  /**
   * Attributes for a session being issued. On a re-issue `inherited` holds
   * the old session's attributes. `user` is the same frozen view the
   * `beforeSessionCreate` hooks of the issue and the second-factor
   * `required` and `enforcement` callbacks get (see there). What the hooks
   * return is copied with the structured clone after the schema: a value it
   * cannot copy (a function) refuses the issue, and a class instance arrives
   * as a plain object without its prototype or `toJSON`.
   */
  sessionAttributes: (context: {
    user: U;
    via: IssueVia;
    inherited: A | undefined;
    /** This issue: the same object in its `beforeSessionCreate` hooks (see there). */
    issue: object;
  }) => MaybePromise<Partial<A>>;
  /**
   * Last check before any session is minted, on every path. With a
   * second-factor plugin it also runs after a correct password, before any
   * challenge is made (`via: 'password'`, `beforeChallenge: true`, with the
   * `sessionAttributes` hooks run for it too), so an account it refuses gets
   * `invalid_credentials`, counted as a wrong password, and never learns its
   * password was right. The session itself comes later (`via:
   * 'second-factor'`, or `'password'` when no challenge is due), and this runs
   * again.
   *
   * A check, not a place to set attributes (that is `sessionAttributes`): the
   * context is frozen, `attributes` and `reissueOf` are frozen deep copies,
   * `meta` a frozen copy, and `user` a frozen view (`frozenUser`), not the
   * caller's object. A write to any of these throws, and the session is
   * minted for that user id, from the attributes as `sessionAttributes` and
   * the schema left them. So no hook can swap `issue`, nor change the user
   * id or email, the meta, an attribute or the replaced session after
   * another hook checked it.
   *
   * Every hook here that gets a user or a session gets such a view, and the
   * flow uses it for everything after the hooks. The view keeps the
   * prototype and copies every own field (string and symbol keys, enumerable
   * or not) once, as read-only data, so getters keep working; plain objects
   * and arrays among them are copied deep and frozen, and the user's `id` and
   * `email` are pinned over any getter. Shared and still writable, so an
   * earlier hook can change it under a later one: class instances among the
   * fields, objects of another realm, and Map and Set entries, typed array
   * bytes and a Date's time anywhere in it; a hook that must trust such a
   * value reads it from your own store. An array subclass becomes a plain
   * array. Private class fields (`#field`) are not copied: a getter or method
   * that reads one throws on the view, so every sign-in of such a user fails.
   * Plain data nested deeper than 64 levels is refused.
   */
  beforeSessionCreate: (context: {
    readonly user: U;
    readonly via: IssueVia;
    readonly attributes: Readonly<A>;
    readonly meta: RequestMeta;
    /**
     * The live session this issue replaces, as the core read it from the
     * store for this user: set for the core's re-issues, and for an app's own
     * via whose `inherit` is a live session of this user (an issue whose
     * `inherit` is not is refused before the hooks, as `session_expired`).
     * A frozen copy, not the object the flow passed.
     */
    readonly reissueOf?: StoredSession<Readonly<A>>;
    /** Set when this runs after a correct password, before any second-factor challenge, not before a session. */
    readonly beforeChallenge?: true;
    /**
     * An empty object made for this one issue and handed to its
     * `sessionAttributes` hooks too, so a hook can key what it computed for
     * the issue on it (a `WeakMap`) and find exactly that here, even with
     * other issues of the same user in flight. Each run of the hooks gets a
     * new one: the run before a challenge and the issue after it are two.
     */
    readonly issue: object;
  }) => MaybePromise<HookResult>;
  /**
   * Runs on every validated request; a refusal revokes the session. Keep it
   * cheap. `session` is a frozen view: a session no view can be made of
   * (`session_too_deep`, `session_not_readable`) is revoked before any hook
   * runs. With no `onSessionValidate` and no `sessionStanding` hook,
   * validation makes no view at all.
   */
  onSessionValidate: (context: {
    readonly session: StoredSession<Readonly<A>>;
    readonly meta: RequestMeta | undefined;
  }) => MaybePromise<HookResult>;
  /**
   * Runs on every validated request after `onSessionValidate` accepted the
   * session: a standing to attach to it for this request (the two-factor
   * plugin's grace or enrollment-only state). A standing never widens access:
   * an `enrollment-only` from any hook wins over a `grace`. Keep it cheap.
   * Only `twoFactor` is read: the pending actions come from the user store.
   */
  sessionStanding: (context: {
    readonly session: StoredSession<Readonly<A>>;
    readonly meta: RequestMeta | undefined;
  }) => MaybePromise<Pick<SessionStanding, 'twoFactor'> | undefined | void>;
  /**
   * After a correct password, before a session: return a challenge to finish
   * the login with a second factor instead. The first hook that returns one
   * wins. `user` is a frozen view, as in `beforeSessionCreate`, so a hook
   * cannot point the sign-in at another account.
   */
  loginChallenge: (context: {
    user: U;
    rememberMe: boolean;
    epoch: number;
    meta: RequestMeta;
  }) => MaybePromise<{ challenge: string; methods: readonly string[] } | null | undefined>;
  /**
   * Whether the user has a second factor turned on (the two-factor plugin
   * answers for a confirmed factor; an app with a factor of its own answers
   * for that). Any `true` wins, and a hook that throws counts as `true`. The
   * OAuth plugin never links a provider account to such a user by matching
   * addresses: the user signs in with their own method and links from inside
   * the session. Read only.
   */
  secondFactorActive: (context: { user: U }) => MaybePromise<boolean>;
  /** Whether a reset may be sent to this account. A refusal is silent (the request answers the same). */
  beforePasswordResetRequest: (context: { user: U }) => MaybePromise<HookResult>;
  /**
   * What applying a reset of this account will ask for, or that it will be
   * refused, for a reset page that checks its link on load
   * (`inspectPasswordReset`). Answer `secondFactor: true` when your
   * `beforePasswordReset` hook will demand a code for this user (the
   * two-factor plugin does for a confirmed factor), and return the same
   * `refuse(...)` your `beforePasswordReset` would for an account it always
   * refuses (one your app closed), so the check answers what the reset
   * would. Any `true` wins; the first refusal answers the check. Read only:
   * spend nothing here.
   */
  passwordResetRequirements: (context: {
    user: U;
  }) => MaybePromise<PasswordResetRequirements | Refusal | undefined | void>;
  /** Before a reset is applied: a second-factor plugin demands its code here. */
  beforePasswordReset: (context: {
    user: U;
    secondFactor: string | undefined;
    meta: RequestMeta;
  }) => MaybePromise<HookResult>;
  /** Before a password change is applied, after the current password was checked. */
  beforePasswordChange: (context: {
    user: U;
    readonly session: StoredSession<Readonly<A>>;
    secondFactor: string | undefined;
    meta: RequestMeta;
  }) => MaybePromise<HookResult>;
  /**
   * Before an email change is requested, after the fresh-auth check: a
   * second-factor plugin demands its step-up or code here. `newEmail` is the
   * normalised address asked for; refuse with a code that does not say whether
   * it is taken.
   */
  beforeEmailChange: (context: {
    user: U;
    readonly session: StoredSession<Readonly<A>>;
    newEmail: string;
    secondFactor: string | undefined;
    meta: RequestMeta;
  }) => MaybePromise<HookResult>;
  /**
   * Before a sensitive action a plugin guards (creating an API key, approving
   * a device), after its fresh-auth check on the live session: a
   * second-factor plugin demands a step-up in this session or a code with the
   * request here, as it does for a password change. `action` names the action
   * (`api_key_create`), for the audit rows. Your own second factor implements
   * it the same way; without one, fresh authentication alone passes.
   * `user` and `session` are frozen views, as in `beforePasswordChange`.
   */
  beforeSensitiveAction: (context: {
    user: U;
    readonly session: StoredSession<Readonly<A>>;
    action: string;
    secondFactor: string | undefined;
    meta: RequestMeta;
  }) => MaybePromise<HookResult>;
  /**
   * After a new account is created, before its verification mail. Awaited on
   * the response path and run only for a new address, so its duration shows in
   * sign-up timing against a taken address: keep it fast, and hand slow work
   * (a welcome mail, a CRM call) to your queue instead of awaiting it here.
   */
  afterRegister: (context: { user: U; meta: RequestMeta }) => MaybePromise<void>;
  /**
   * The opt-in permanent lockout tier just locked this account; it stays
   * locked until an admin calls `auth.lockout.clear`. Alert support or the
   * owner here. Runs off the response path, only for an address with an
   * account; errors are logged, never thrown into the flow.
   */
  onPermanentLock: (context: {
    userId: string;
    email: string;
    meta: RequestMeta;
  }) => MaybePromise<void>;
  /**
   * A correct password at login is on the breach list
   * (`password.breachCheckAtLogin`). The sign-in is not refused: make the user
   * choose a new password here (flag the account so your app sends them to the
   * password change page). Runs off the response path, after a correct
   * password and before any second factor, beside the `password-breached`
   * mail: once a year at most per account and stored password hash (again
   * when the marker store fails). Errors are logged, never thrown into the
   * flow. `meta` is the login's request.
   */
  onBreachedPassword: (context: {
    userId: string;
    email: string;
    meta: RequestMeta;
  }) => MaybePromise<void>;
  /**
   * The owner is taking the account back or locking it down: a password reset,
   * the revert of an email change, a password change or signing out
   * everywhere (`reason`). Remove here any way in that is neither the password
   * nor a session (the OAuth plugin removes provider links). Runs twice inside
   * the revocation: before the sessions are revoked, and again after, so a way
   * in added between the two goes too; make it idempotent (the second run
   * usually finds nothing left to remove). Awaited on the response path. An
   * error in either run still lets the sessions be revoked and the other runs
   * happen, then fails the flow (the revocation throws), even when the second
   * run succeeds: a recovery never reports success while a way in may have
   * remained. Steps a caller runs after the revocation belong in `finally`.
   */
  secureAccount: (context: { userId: string; reason: SecuringReason }) => MaybePromise<void>;
  /**
   * `auth.accounts.disable` closed the account: end here every credential
   * of the account that lives outside the core (API keys, provider tokens,
   * trusted devices, a pending second-factor enrolment). Runs after the
   * account's sessions are revoked and its links and codes voided, so a
   * credential made before then is ended here. Must be idempotent: a
   * repeated `disable` runs it again. Awaited; every hook runs even after
   * one throws, and then `disable` throws `AccountStepError` with step
   * `hooks`, for the caller to repeat it. Never restore anything on enable:
   * the user signs in again.
   */
  onAccountDisabled: (context: { userId: string }) => MaybePromise<void>;
  /**
   * Before an account is erased (`auth.accounts.delete`,
   * `requestDeletion` and the deletion job), before anything is written:
   * answer the scopes the erasure would leave without an admin, given the
   * app's `scopes` decisions (the membership plugin does). Any scope
   * listed refuses the deletion with `last_admin`. Read only. Throw
   * `AuthConfigError` when your store cannot erase what it holds, so the
   * deletion stops before it starts.
   */
  beforeAccountDeletion: (context: {
    readonly userId: string;
    readonly scopes: ScopeDecisions;
  }) => MaybePromise<{ readonly lastAdminOf: readonly string[] } | undefined | void>;
  /**
   * An account is being erased: delete here everything your plugin or app
   * keeps about it (provider accounts, API keys, second factors,
   * memberships, invitations sent to and by it). Runs after its sessions
   * are ended and every link and code is deleted, and before the user row
   * goes, so the row is deleted only once every hook resolved. Must be
   * idempotent: an erasure that failed runs every hook again. `email` is the
   * address the account held. Awaited; every hook runs even after one
   * throws, and then the erasure throws `AccountStepError` with step
   * `hooks`, keeping the user row for a repeat.
   */
  onAccountDeleted: (context: {
    readonly userId: string;
    readonly email: string;
    readonly scopes: ScopeDecisions;
  }) => MaybePromise<void>;
  /**
   * The user row of an erased account is gone (or kept as a tombstone): a
   * last sweep for rows a request wrote after the `hooks` step listed them,
   * such as a membership an admin added while the erasure ran (the
   * membership plugin) or an invitation to the address (the invitations
   * plugin). Runs once, only for the erasure that deleted the row. Must be
   * idempotent. Awaited; every hook runs even after one throws, and a throw
   * is logged, not rethrown: the row is gone, so no repeat could run it
   * again, and the erasure still answers `deleted`.
   */
  afterAccountDeleted: (context: {
    readonly userId: string;
    readonly email: string;
  }) => MaybePromise<void>;
  /**
   * The auth data of an account is being exported (`accounts.exportData`,
   * `accounts.exportOwnData`): answer the sections your plugin holds for it
   * (the two-factor, OAuth, API keys, membership and invitations plugins
   * each answer theirs). Read only, and never a secret: the core copies
   * only the fields each section's type names, so anything else a hook
   * answers is dropped. Each section may come from one hook only; a second
   * answer, or a field of the wrong type, throws. `email` is the account's
   * address, null when the user store holds no live user for the id. Throw
   * `AuthConfigError` when your store cannot list what it holds. Awaited.
   */
  accountExport: (context: {
    readonly userId: string;
    readonly email: string | null;
  }) => MaybePromise<AccountExportSections | undefined | void>;
  /**
   * Sessions ended: close their sockets, drop caches. Errors are logged, never
   * thrown into the flow. Reason `evicted`: a new session pushed these past
   * `session.maxPerUser`; it fires once per issued session that evicted any,
   * with the ids that issue removed (`IssuedSession.evicted`, and their handles
   * as `IssuedSession.evictedHandles`). With a store that caps in its own
   * write, it also fires for a sign-in the epoch fence then refused, with the
   * ids that write removed, still with reason `evicted`: they were deleted by
   * the cap before the revocation landed, and the revocation's own call
   * (reason `revoke-all`, `password-change` and the like) does not list them.
   * Awaited on the response path (on sign-in when the cap evicts): keep it fast
   * and queue slow work.
   */
  onSessionsRevoked: (context: {
    userId: string;
    /** The internal store keys of the ended sessions. Server-side only: never send them to a client. */
    sessionIds: readonly string[];
    /**
     * The public handles of the same sessions, in the same order: what
     * `sessions.list` showed for them, so a client's list can drop them.
     */
    sessionHandles: readonly string[];
    reason: RevocationReason;
    /** The scope a scoped change concerns (a membership change in that scope); absent otherwise. */
    scope?: string;
  }) => MaybePromise<void>;
}

export type HookName = keyof AuthHooks<AuthUser, unknown>;

/** Each seam takes one hook or a list; lists run in order. */
export type HookInput<U extends AuthUser, A> = {
  readonly [K in keyof AuthHooks<U, A>]?: AuthHooks<U, A>[K] | ReadonlyArray<AuthHooks<U, A>[K]>;
};

export type HookLists<U extends AuthUser, A> = {
  readonly [K in keyof AuthHooks<U, A>]: ReadonlyArray<AuthHooks<U, A>[K]>;
};

const HOOK_NAMES: readonly HookName[] = [
  'sessionAttributes',
  'beforeSessionCreate',
  'onSessionValidate',
  'sessionStanding',
  'loginChallenge',
  'secondFactorActive',
  'beforePasswordResetRequest',
  'passwordResetRequirements',
  'beforePasswordReset',
  'beforePasswordChange',
  'beforeEmailChange',
  'beforeSensitiveAction',
  'afterRegister',
  'onPermanentLock',
  'onBreachedPassword',
  'secureAccount',
  'onAccountDisabled',
  'beforeAccountDeletion',
  'onAccountDeleted',
  'afterAccountDeleted',
  'accountExport',
  'onSessionsRevoked',
];

/** Merges hook inputs in order (plugins first, then the app). */
export function mergeHooks<U extends AuthUser, A>(
  inputs: ReadonlyArray<HookInput<U, A> | undefined>,
): HookLists<U, A> {
  const lists: Record<string, unknown[]> = {};

  for (const name of HOOK_NAMES) lists[name] = [];

  for (const input of inputs) {
    if (!input) continue;

    for (const name of HOOK_NAMES) {
      const value = (input as Record<string, unknown>)[name];

      if (value === undefined) continue;

      const entries: readonly unknown[] = Array.isArray(value) ? (value as unknown[]) : [value];

      lists[name]?.push(...entries);
    }
  }

  return lists as unknown as HookLists<U, A>;
}

/**
 * Who added each hook of one seam, in the order `mergeHooks` lists them
 * (give it the same inputs in the same order): one name per hook.
 */
export function hookOwners(
  name: HookName,
  sources: ReadonlyArray<readonly [owner: string, input: object | undefined]>,
): string[] {
  const owners: string[] = [];

  for (const [owner, input] of sources) {
    const value = (input as Record<string, unknown> | undefined)?.[name];

    if (value === undefined) continue;

    const count = Array.isArray(value) ? value.length : 1;

    for (let index = 0; index < count; index++) owners.push(owner);
  }

  return owners;
}

/** Runs refusal hooks in order and returns the first refusal. */
export async function firstRefusal<C>(
  hooks: ReadonlyArray<(context: C) => MaybePromise<HookResult>>,
  context: C,
): Promise<Refusal | null> {
  for (const hook of hooks) {
    const result = await hook(context);

    if (result && result.refuse === true) return result;
  }

  return null;
}
