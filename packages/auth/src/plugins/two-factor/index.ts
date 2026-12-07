/**
 * @noctcore/auth/two-factor: a second factor that a stolen password cannot get
 * past, including through the recovery and reset paths. TOTP (RFC 6238),
 * recovery codes, trusted devices, step-up for sensitive actions, and
 * enforcement the app decides per user (with a grace period and a sweep,
 * re-checked on every request, through `enforcement`).
 *
 * It is a plugin: hooks on the core seams and flows under `auth.twoFactor`,
 * never HTTP endpoints. Every session it issues goes through the core's
 * `issueSession`.
 *
 * ```ts
 * const auth = createAuth({ ...config, plugins: [twoFactor({ store, cipher, issuer: 'Acme' })] });
 * const login = await auth.login({ email, password, meta });
 * if (login.ok && login.value.kind === 'challenge') {
 *   await auth.twoFactor.verifyChallenge({ challenge: login.value.challenge, proof: { kind: 'totp', code }, meta });
 * }
 * ```
 *
 * Guide: Learn, "Second factors"; Build, "Two-factor".
 */
import {
  startChallenge,
  verifyChallenge,
  type StartChallengeInput,
  type VerifyChallengeInput,
} from './challenge';
import {
  confirmEnrollment,
  enroll,
  type ConfirmEnrollmentInput,
  type EnrollInput,
} from './enrollment';
import {
  refreshStanding,
  STANDING_ATTRIBUTE,
  sweepUnenrolled,
  type SweepInput,
} from './enforcement';
import { twoFactorHooks } from './hooks';
import {
  disable,
  regenerateRecoveryCodes,
  reset,
  revokeTrustedDevices,
  status,
} from './management';
import { resolveSettings, type TwoFactorOptions, type TwoFactorSettings } from './options';
import type { SecondFactorProof } from './proofs';
import { createRuntime, type Context, type Runtime } from './runtime';
import { requireStepUp, stepUp, verifyProof, type VerifyProofInput } from './step-up';
import { TRUSTED_DEVICE_COOKIE } from './trusted-devices';
import { definePlugin } from '../../core/plugins';
import { parseCookieHeader, prefixedCookieName } from '../../http/cookie';
import type { StoredSession } from '../../ports/stores';
import { AuthConfigError } from '../../shared/errors';
import type { RequestMeta } from '../../shared/meta';
import { DEVICE_CLOCK_SKEW_MS } from '../../shared/clock-skew';

export type {
  ChallengeMethod,
  ChallengeProof,
  PassedChallenge,
  StartChallengeInput,
  VerifyChallengeInput,
} from './challenge';
export type { VerifyProofInput } from './step-up';
export type {
  ConfirmedEnrollment,
  ConfirmEnrollmentInput,
  EnrollInput,
  Enrollment,
} from './enrollment';
export type { SweepInput, SweepResult } from './enforcement';
export { TWO_FACTOR_REQUIRED_REVOCATION, TWO_FACTOR_STANDING_REVOCATION } from './enforcement';
export { TWO_FACTOR_RESET_REVOCATION } from './management';
export type { TwoFactorStatus } from './management';
export type {
  AttemptRule,
  ImportedRecoveryCodes,
  TwoFactorEnforcement,
  TwoFactorOptions,
  TwoFactorPolicy,
} from './options';
export type { TwoFactorStanding } from '../../core/hooks';
export type { SecondFactorProof } from './proofs';
export type { TrustedDevice } from './trusted-devices';
export { importedRecoveryCodeHashes, RECOVERY_CODE_COUNT } from './recovery-codes';
export { TOTP_DIGITS, TOTP_PERIOD_SECONDS, totpCode } from './totp';
export type {
  SecretCipher,
  StoredStepUp,
  StoredTotpFactor,
  StoredTrustedDevice,
  TwoFactorStore,
} from '../../ports/two-factor';

/**
 * Refuses a trusted device that could outlive the session store's epoch. The
 * stored record is deleted on revocation, but the epoch is the fence when that
 * fails, and a lapsed epoch reads as 0 again. Its `expiresAt` comes from the
 * trusting server's clock, so the same clock skew margin as device tokens
 * applies.
 */
function assertEpochOutlivesTrustedDevices(
  settings: TwoFactorSettings,
  epochTtlMs: number | undefined,
): void {
  const ttlMs = settings.trustedDevices?.ttlMs;

  if (
    // Stryker disable next-line ConditionalExpression,LogicalOperator: an undefined operand makes the sum or the comparison NaN, which is never greater, so the two presence checks only document intent
    ttlMs !== undefined &&
    // Stryker disable next-line ConditionalExpression: same as above
    epochTtlMs !== undefined &&
    ttlMs + DEVICE_CLOCK_SKEW_MS > epochTtlMs
  ) {
    throw new AuthConfigError(
      `twoFactor: the session store keeps a revocation epoch for ${epochTtlMs} ms, but trusted devices may last ${ttlMs} ms plus ${DEVICE_CLOCK_SKEW_MS} ms of clock skew: lower trustedDevices.ttl or raise the store's epochTtl`,
    );
  }
}

/**
 * Under `'at-issue'`, a session attribute schema that refuses
 * `twoFactorStanding` would refuse every sign-in: fail at startup instead.
 * Checked only when the schema accepts `{}`, since a schema with required
 * keys of its own cannot be probed with the stamp alone.
 */
function assertSchemaKeepsStanding(settings: TwoFactorSettings, context: Context): void {
  if (settings.standing === null || !context.parseSessionAttributes({}).ok) return;

  const sample = { [STANDING_ATTRIBUTE]: `0.${'0'.repeat(64)}` };

  const parsed = context.parseSessionAttributes(sample);

  if (!parsed.ok)
    throw new AuthConfigError(
      `twoFactor: enforcementStanding 'at-issue' stamps the ${STANDING_ATTRIBUTE} session attribute, and your session.attributes schema refuses it: allow it as an optional string`,
    );

  const kept = (parsed.value as Record<string, unknown> | null)?.[STANDING_ATTRIBUTE];

  if (kept !== sample[STANDING_ATTRIBUTE])
    context.logger.warn(
      "twoFactor: the session.attributes schema drops twoFactorStanding, so enforcementStanding 'at-issue' saves no reads",
    );
}

/**
 * The two-factor plugin. `A` is the app's session attribute type, so the
 * sessions the flows return are typed like the core's.
 */
export function twoFactor<A = Record<string, never>>(options: TwoFactorOptions) {
  const settings = resolveSettings(options);
  let bound: Runtime | null = null;

  // The hooks run only inside flows, and `createAuth` builds the flows (and so
  // binds the context) before it returns, so a hook always finds it.
  const runtime = (): Runtime => {
    if (!bound) throw new AuthConfigError('twoFactor: pass the plugin to createAuth before use');

    return bound;
  };

  return definePlugin({
    id: 'twoFactor',
    hooks: twoFactorHooks(runtime, {
      enforced: settings.enforcement !== null,
      standing: settings.standing,
    }),
    flows: (context) => {
      if (bound) throw new AuthConfigError('twoFactor: one plugin instance per createAuth');

      assertEpochOutlivesTrustedDevices(settings, context.sessions.epochTtlMs);
      assertSchemaKeepsStanding(settings, context as Context);

      const r = createRuntime(context as Context, options.store, options.cipher, settings);
      const cookieName = prefixedCookieName(context.cookie, TRUSTED_DEVICE_COOKIE);

      bound = r;

      return {
        /** Starts enrollment: a pending secret for a fresh session or an `enroll` challenge. */
        enroll: (input: EnrollInput<A>) => enroll(r, input),
        /** Activates the pending secret with a code from it; returns the recovery codes. */
        confirmEnrollment: (input: ConfirmEnrollmentInput<A>) => confirmEnrollment<A>(r, input),
        /**
         * The challenge for a sign-in your app authenticated itself (an identity
         * provider, a magic link of its own): null when no factor is due, so
         * you issue your own session; else finish it with `verifyChallenge`.
         */
        challenge: (input: StartChallengeInput) => startChallenge(r, input),
        /**
         * Checks a second factor for a user your flow identified without a
         * session; never issues or touches one. The same budget as the challenge.
         * Call it only for someone who proved control of the account.
         */
        verifyProof: (input: VerifyProofInput) => verifyProof(r, input),
        /**
         * An admin's reset of another user's factor, codes and trusted devices.
         * Call it only after your own checks; revoking the sessions stays yours.
         */
        reset: (input: { userId: string; actor?: string; meta: RequestMeta }) => reset(r, input),
        /** Finishes a challenged login with a code, a recovery code or a trusted device. */
        verifyChallenge: (input: VerifyChallengeInput) => verifyChallenge<A>(r, input),
        /** Proves the second factor in this session, for the step-up window. */
        stepUp: (input: {
          session: StoredSession<A>;
          proof: SecondFactorProof;
          meta: RequestMeta;
        }) => stepUp(r, input),
        /** Guard for the app's sensitive actions: fresh authentication plus a recent proof. */
        requireStepUp: (session: StoredSession<A>) => requireStepUp(r, session),
        /** Turns the factor off: needs a step-up, refused when the factor is required. */
        disable: (input: { session: StoredSession<A>; meta: RequestMeta }) => disable(r, input),
        /** A new set of recovery codes; every old one dies. Needs a step-up. */
        regenerateRecoveryCodes: (input: { session: StoredSession<A>; meta: RequestMeta }) =>
          regenerateRecoveryCodes(r, input),
        /** Whether the factor is on, pending or required, and how many recovery codes are left. */
        status: (session: StoredSession<A>) => status(r, session),
        /** Forgets every trusted device of the user. */
        revokeTrustedDevices: (input: { session: StoredSession<A>; meta: RequestMeta }) =>
          revokeTrustedDevices(r, input),
        /**
         * With `enforcement`: revokes the sessions of the listed users who
         * must have a factor, have none and are past their grace window
         * (reason `two-factor-required`). Call it from your scheduler.
         */
        sweepUnenrolled: (input: SweepInput) => sweepUnenrolled(r, input),
        /**
         * With `enforcement`: ends the user's sessions after you require a
         * factor of them or change their policy, so the next sign-in is
         * stamped from the new answer (under `'live'` too, so a stamp from an
         * earlier spell under `'at-issue'` cannot come back).
         */
        refreshStanding: (input: { userId: string }) => refreshStanding(r, input),
        /** The name of the trusted-device cookie (`__Host-two-factor-device` when secure). */
        trustedDeviceCookieName: cookieName,
        /** Reads the trusted-device token out of a `Cookie` header. */
        readTrustedDeviceToken: (cookieHeader: string | null | undefined) =>
          parseCookieHeader(cookieHeader).get(cookieName) ?? null,
      };
    },
  });
}
