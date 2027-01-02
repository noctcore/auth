/**
 * What the helpers for an app's own tests share: the auth they take, the
 * request they act as, the two-factor flows they call when the app has the
 * plugin, and how they fail.
 *
 * Guide: Build, "Testing your app".
 */
import { encodeHexLowerCase } from '@oslojs/encoding';
import type { Auth } from '../create-auth';
import { randomBytes } from '../crypto/random';
import type { IssuedSession } from '../core/plugin-context';
import type {
  ConfirmEnrollmentInput,
  ConfirmedEnrollment,
  EnrollInput,
  Enrollment,
} from '../plugins/two-factor/enrollment';
import type { PassedChallenge, VerifyChallengeInput } from '../plugins/two-factor/challenge';
import type { AuthUser } from '../ports/stores';
import type { AuthFailure, AuthResult } from '../shared/errors';
import type { RequestMeta } from '../shared/meta';

/**
 * A `createAuth` result, as far as the helpers read it. Pass the one your
 * test built with `allowTestHelpers: true`, on the stores the app under test
 * reads, so what the helpers write is what the app sees.
 */
export type TestAuth<U extends AuthUser, A> = Pick<
  Auth<U, A>,
  'context' | 'register' | 'login' | 'logout' | 'verifyEmailLink' | 'flush' | 'normalizeEmail'
>;

/** The two-factor plugin's flows the helpers call. */
export interface TwoFactorFlows<A> {
  enroll(input: EnrollInput<A>): Promise<AuthResult<Enrollment>>;
  confirmEnrollment(input: ConfirmEnrollmentInput<A>): Promise<AuthResult<ConfirmedEnrollment<A>>>;
  verifyChallenge(input: VerifyChallengeInput): Promise<AuthResult<PassedChallenge<A>>>;
}

/** The two-factor plugin's flows on `auth`, or null when the app has not installed it. */
export function twoFactorFlows<U extends AuthUser, A>(
  auth: TestAuth<U, A>,
): TwoFactorFlows<A> | null {
  const flows: unknown = (auth as { readonly twoFactor?: unknown }).twoFactor;

  if (typeof flows !== 'object' || flows === null) return null;

  const { enroll, confirmEnrollment, verifyChallenge } = flows as Record<string, unknown>;

  return typeof enroll === 'function' &&
    typeof confirmEnrollment === 'function' &&
    typeof verifyChallenge === 'function'
    ? (flows as TwoFactorFlows<A>)
    : null;
}

/**
 * The request a helper acts as: `meta` over a user agent that names the
 * helpers and, unless `meta.ip` is given, an address of its own in the
 * documentation range 2001:db8::/32, a new /64 each call, so the per-address
 * limits of the doors a suite walks through do not add up across its tests.
 */
export function helperMeta(meta: Partial<RequestMeta> = {}): RequestMeta {
  const hex = encodeHexLowerCase(randomBytes(4));

  return {
    ip: `2001:db8:${hex.slice(0, 4)}:${hex.slice(4)}::1`,
    userAgent: 'noctcore-auth-testing',
    ...meta,
  };
}

/** The error a helper throws when a flow it called refused: the flow's code and audit reason. */
export function refusedBy(helper: string, step: string, failure: AuthFailure): Error {
  return new Error(`${helper}: ${step} was refused with ${failure.code} (${failure.reason})`);
}

/** The helper's answer for a flow that returned a session, or throws the flow's refusal. */
export function sessionOf<A>(
  helper: string,
  step: string,
  result: AuthResult<IssuedSession<A>>,
): IssuedSession<A> {
  if (!result.ok) throw refusedBy(helper, step, result);

  return result.value;
}
