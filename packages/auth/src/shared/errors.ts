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
import type { AuthErrorCode } from './result-codes';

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
