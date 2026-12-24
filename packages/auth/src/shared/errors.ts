/**
 * Results instead of exceptions, and public codes that never reveal account
 * state.
 *
 * Every flow returns an `AuthResult`. A refusal carries two things: `code`,
 * the only part that may reach the client, from a closed set designed so that
 * "no such account", "wrong password" and "locked" all read the same; and
 * `reason`, the internal cause for the audit row and the metrics, which must
 * never cross the wire. Frameworks send `toPublicError(failure)`, never the
 * failure itself.
 *
 * The codes, with what each means and its default message, are the
 * catalogue in result-codes.ts.
 *
 * Guide: Learn, "Enumeration".
 */
import { DEFAULT_RESULT_MESSAGES, type AuthErrorCode } from './result-codes';

export type { AuthErrorCode } from './result-codes';

export interface AuthFailure {
  readonly ok: false;
  readonly code: AuthErrorCode;
  /** Internal cause for audit and metrics. Never send it to the client. */
  readonly reason: string;
  /** Set on `rate_limited`, and on a temporary `account_locked`: when the refusal ends. */
  readonly retryAfterSeconds?: number;
}

export interface AuthSuccess<T> {
  readonly ok: true;
  readonly value: T;
}

export type AuthResult<T> = AuthSuccess<T> | AuthFailure;

export function ok<T>(value: T): AuthSuccess<T>;
export function ok(): AuthSuccess<void>;

export function ok<T>(value?: T): AuthSuccess<T | undefined> {
  return { ok: true, value };
}

export function fail(
  code: AuthErrorCode,
  reason: string,
  extra?: { retryAfterSeconds?: number },
): AuthFailure {
  return extra?.retryAfterSeconds === undefined
    ? { ok: false, code, reason }
    : { ok: false, code, reason, retryAfterSeconds: extra.retryAfterSeconds };
}

/**
 * An audit reason that came from outside the library (a provider's
 * `OAuthError`), or `fallback` when it is spelled like a result code or
 * `internal`. No reason the library writes reads as a code, so an app that
 * passed a reason to `messageFor` by mistake gets the `internal` message, not
 * the message of another code.
 */
export function externalReason(reason: string, fallback: string): string {
  // The message keys: every code, and `internal`.
  return Object.hasOwn(DEFAULT_RESULT_MESSAGES, reason) ? fallback : reason;
}

/** The part of a failure that may be sent to the client. */
export function toPublicError(failure: AuthFailure): {
  code: AuthErrorCode;
  retryAfterSeconds?: number;
} {
  return failure.retryAfterSeconds === undefined
    ? { code: failure.code }
    : { code: failure.code, retryAfterSeconds: failure.retryAfterSeconds };
}

/**
 * Thrown only for programming and configuration errors (a missing store, an
 * invalid option), never for anything a user did.
 */
export class AuthConfigError extends Error {
  override readonly name = 'AuthConfigError';
}

/**
 * A step of `auth.accounts.disable`, `enable` or `delete`, in the order they
 * run; `user` is the last step of a deletion, the user row itself.
 */
export type AccountStep = 'state' | 'sessions' | 'tokens' | 'hooks' | 'user';

/**
 * Thrown by `auth.accounts.disable`, `enable` and `delete` (and the
 * deletion flows) when a step failed. Every step still ran (`disable` ends
 * what it can), except that a deletion never runs its `user` step after an
 * earlier one failed; `step` is the first that failed and `failedSteps` all
 * of them, and `cause` that step's error. Every call is safe to repeat:
 * call again until it returns. Never sent to a client.
 */
export class AccountStepError extends Error {
  override readonly name = 'AccountStepError';
  readonly step: AccountStep;
  readonly failedSteps: readonly AccountStep[];
  readonly userId: string;
  /**
   * Set by a deletion that took the account over before a step failed: the
   * time of its erasure (the account's `disabledAt`, whole ms). A retry job
   * for it carries this as `requestedAt`. Undefined when nothing was taken
   * over, and on `disable` and `enable`.
   */
  readonly requestedAt: number | undefined;

  constructor(
    userId: string,
    failures: readonly { readonly step: AccountStep; readonly error: unknown }[],
    options: { readonly cause?: unknown; readonly requestedAt?: number } = {},
  ) {
    const [first] = failures;
    const steps = failures.map((failure) => failure.step);

    super(`Account step failed: ${steps.join(', ')}; call again to finish`, {
      cause: options.cause ?? first?.error,
    });

    this.userId = userId;
    this.step = first?.step ?? 'state';
    this.failedSteps = Object.freeze(steps);
    this.requestedAt = options.requestedAt;
  }
}
