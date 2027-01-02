/**
 * Audit events. Every flow emits one for each success and each refusal, with
 * the internal `reason` a client never sees.
 *
 * Ordering: an event that records a GRANT (a session created, a password
 * changed) is awaited before the flow returns the grant, so a crash cannot
 * leave a grant without its row. A failing sink never fails the flow: the error
 * goes to the Logger. Events carry ids and reasons, never secrets.
 */
import type { RequestMeta } from '../shared/meta';

export type AuthEventType =
  | 'register.created'
  | 'register.existing'
  | 'register.refused'
  | 'login.success'
  | 'login.failure'
  | 'login.challenge'
  | 'logout'
  | 'session.created'
  | 'session.revoked'
  | 'sessions.revoked'
  /**
   * Your support staff listed a user's sessions (`auth.admin.sessions.list`):
   * `userId` is the user, `data.actor` who listed them, `data.count` how many.
   */
  | 'admin.sessions_listed'
  | 'email.verification_sent'
  /** Someone with no session asked for a verification mail; uniform for every address, so it names no account. */
  | 'email.verification_requested'
  /** That request mailed nothing; `reason` says why. */
  | 'email.verification_request_ignored'
  | 'email.verified'
  | 'email.verification_failed'
  /** Email change: a request (uniform whether or not the new address is taken), a refusal, a confirmed change. */
  | 'email.change_requested'
  /**
   * A confirm whose address write threw and whose account could not be read
   * back carries reason `email_change_unconfirmed` and `review: true` (and
   * `revertible: false` when the old address was not verified): look at the
   * account, the address may have been changed.
   */
  | 'email.change_failed'
  /** Carries `revertible: false` when the old address was not verified, so nothing can undo it. */
  | 'email.changed'
  /** A revert link restored the old address. Carries `review: true`: look at the account. */
  | 'email.change_reverted'
  | 'email.change_revert_failed'
  /** Support ended an account's lockout after a revert that could not finish. Carries `review: true`. */
  | 'email.revert_lockout_cleared'
  | 'password.reset_requested'
  | 'password.reset_request_ignored'
  /** A reset link or code was stored for the account, and its mail is handed over next; `data.kind` is `link` or `code`. */
  | 'password.reset_issued'
  /** A reset page checked a live link or ticket without spending it (`inspectPasswordReset`). */
  | 'password.reset_inspected'
  /** The link or ticket a reset page checked is unknown, expired or spent; nothing was spent. */
  | 'password.reset_inspect_failed'
  /** `auth.revokePasswordResets` voided at least one live reset link, code or ticket of the account. */
  | 'password.reset_revoked'
  | 'password.reset_code_verified'
  | 'password.reset_code_failed'
  | 'password.reset'
  | 'password.reset_failed'
  | 'password.changed'
  | 'password.change_failed'
  | 'password.rehashed'
  /**
   * The breached-password check could not answer; the password was accepted
   * unchecked. At login (`data.at: 'login'`) it carries the user id.
   */
  | 'password.breach_check_unavailable'
  /**
   * A login's password is on the breach list (`password.breachCheckAtLogin`):
   * written after a correct password, before any second factor, for every
   * such login; the sign-in went ahead. Carries the user id, never the
   * password, its hash or its hash prefix.
   */
  | 'password.breached_at_login'
  | 'account.locked'
  /** The opt-in permanent tier locked the account; only an admin clears it. */
  | 'account.locked_permanently'
  /** An admin cleared the account's lock (`auth.lockout.clear`). */
  | 'account.lock_cleared'
  /**
   * `auth.accounts.disable` closed the account. `data.reason` is the app's
   * reason code and `data.actor` the admin, when named: admin data, written
   * here and never in an answer.
   */
  | 'account.disabled'
  /** `auth.accounts.enable` opened the account again (`data.actor`: the admin, when named). */
  | 'account.enabled'
  /**
   * An action the account must finish was added (`auth.accounts.requireAction`,
   * or the breach check at login): `data.action` names it, `data.actor` who
   * asked (the admin your call named, or `breach-check`), when known.
   */
  | 'account.action_required'
  /**
   * A pending action was taken off: `data.action` names it, `data.actor` who
   * (`self` when the flow that finishes a built-in action succeeded, or the
   * actor your `clearAction` call named).
   */
  | 'account.action_cleared'
  /**
   * The user asked to delete their account and a grace period applies: the
   * account is disabled and the cancel link mailed. `data.deleteAt` is when
   * the deletion job may finish it (ms since the epoch, as text).
   */
  | 'account.deletion_requested'
  /** A deletion was refused before anything was written (`reason`: why, such as the last admin of a scope). */
  | 'account.deletion_refused'
  /** The cancel link was used during the grace period: the account is open again. */
  | 'account.deletion_cancelled'
  /** A cancel link that is unknown, expired or spent, or for an account with no pending deletion. */
  | 'account.deletion_cancel_failed'
  /**
   * An erasure began: the account is disabled and its credentials are
   * being deleted. `data.actor` names who asked (`self` for the user's own
   * request, otherwise the support actor given).
   */
  | 'account.deletion_started'
  /**
   * The account is erased: the user row is gone (or a tombstone). Carries
   * `data.actor` and `data.pseudonym`, the keyed hash of the user id an app
   * that pseudonymises its audit rows writes in place of it.
   */
  | 'account.deleted'
  /**
   * The auth data held for the account was exported: by its owner
   * (`accounts.exportOwnData`, `data.via: 'self'`) or by support
   * (`accounts.exportData`, `data.via: 'support'`, `data.actor` when named).
   */
  | 'account.exported'
  /** The owner's export was refused (`reason`: why); nothing was read. */
  | 'account.export_refused'
  | 'rate_limit.exceeded'
  /**
   * A door in log mode (`throttle.doors`, `mode: 'log'`) would have refused:
   * nothing was refused. One row per window; `reason` is the door.
   */
  | 'rate_limit.logged'
  /** The two-factor plugin's events. */
  | 'two_factor.enrollment_started'
  | 'two_factor.enabled'
  | 'two_factor.disabled'
  | 'two_factor.verified'
  | 'two_factor.failed'
  | 'two_factor.refused'
  | 'two_factor.step_up'
  | 'two_factor.recovery_code_used'
  | 'two_factor.recovery_codes_generated'
  | 'two_factor.trusted_device_added'
  | 'two_factor.trusted_devices_revoked'
  /** An admin reset the user's factor (`userId`: the user; `data.actor`: the admin, when named). */
  | 'two_factor.reset'
  /** The membership plugin's events. `userId` is the acting admin, `data.target` the member. */
  | 'membership.added'
  | 'membership.role_changed'
  | 'membership.removed'
  | 'membership.refused'
  | 'invitation.created'
  | 'invitation.deduplicated'
  | 'invitation.revoked'
  | 'invitation.accepted'
  | 'invitation.refused'
  /** The OAuth plugin's events: a refused authorization request or callback, a link refused by the linking rules, a link, an unlink. */
  | 'oauth.failed'
  | 'oauth.link_refused'
  | 'oauth.linked'
  | 'oauth.unlinked'
  /** The API keys plugin's events. Never the secret: `data.key` is the public key id. */
  | 'api_key.created'
  | 'api_key.grant_issued'
  | 'api_key.revoked'
  | 'api_key.refused'
  /** A key that did not match: `data.cause` is `unknown_key` or `wrong_secret`, the answer is the same. */
  | 'api_key.verify_failed'
  /**
   * The device-code plugin's events. Never a code or a credential:
   * `data.login` is the login's public id, `data.client` its client id.
   */
  | 'device_code.started'
  | 'device_code.approved'
  | 'device_code.denied'
  | 'device_code.redeemed'
  | 'device_code.refused';

export interface AuthEvent {
  readonly type: AuthEventType;
  readonly userId?: string;
  readonly reason?: string;
  readonly data?: Readonly<Record<string, string | number | boolean>>;
}

/** One row an audit sink wrote, as `AuditSink.forUser` reads it back. */
export interface AuditRecord extends AuthEvent {
  /** When the sink stored it, in ms since the epoch. */
  readonly at: number;
  /** The request's address and user agent, when the sink kept them. */
  readonly ip?: string;
  readonly userAgent?: string;
}

/** What `AuditSink.forUser` asks for: one page of a user's rows. */
export interface AuditQuery {
  readonly userId: string;
  /** The most rows to answer, at least 1. */
  readonly limit: number;
  /** The `next` of the page before; left out for the first page. */
  readonly cursor?: string;
}

/** One page of a user's rows, newest first. */
export interface AuditPage {
  readonly records: readonly AuditRecord[];
  /** The cursor of the next page, or null when this is the last. */
  readonly next: string | null;
}

export interface AuditSink {
  emit(event: AuthEvent, meta: RequestMeta | undefined): Promise<void>;
  /**
   * Reads back the rows whose `userId` is this user's, newest first, one
   * page at a time: at most `limit` rows, then the cursor of the next page
   * (null after the last). Rows of another user never appear, and walking
   * every page from the first answers each row once. Optional: the account
   * export reads it for its audit section, which is null without it. It is
   * the read the planned audit store builds on.
   */
  forUser?(query: AuditQuery): Promise<AuditPage>;
}
