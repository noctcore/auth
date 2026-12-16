// Two-factor (TOTP, recovery codes, trusted devices, step-up), through
// `auth.twoFactor` (the plugin, src/auth.ts) with `PrismaTwoFactorStore` and an
// AES-256-GCM cipher for the secrets (`aesGcmCipher`, src/auth.ts).
//
//   enroll, then confirm      settings: a QR code or secret, then the first code
//   login challenge           a password login answers `challenge`; the second
//                             factor finishes it, as a code, a recovery code or
//                             the trusted-device cookie
//   step-up                   proves the factor again before a sensitive action
//   recovery codes, disable   both need a recent step-up
//
// The device-approval route (routes/device-code.ts) and the email change
// (routes/email-change.ts) pass a `second_factor` code to the flows, which
// accept a code or a step-up held by the session.
import { safeReturnTo } from '@noctcore/auth';
import type { ChallengeProof, SecondFactorProof } from '@noctcore/auth/two-factor';
import { failure, noSession, send, sendPage, str } from '../http';
import { renderPage, type PageSpec } from '../pages';
import type { App, Route } from '../types';

/**
 * The page an OAuth sign-in lands on when the account has a second factor: the
 * challenge is in the fragment (never a query), the checked return path is in
 * `returnTo`.
 */
const SECOND_FACTOR_PAGE: PageSpec = {
  title: 'Second factor',
  intro: 'Enter the code from your authenticator app, or one of your recovery codes.',
  fields: [
    { name: 'code', label: 'Authenticator code', type: 'text', autocomplete: 'one-time-code' },
    { name: 'recovery_code', label: 'Or a recovery code', type: 'text', autocomplete: 'off' },
    {
      name: 'remember_device',
      label: 'Remember this device',
      type: 'checkbox',
      autocomplete: 'off',
    },
  ],
  actions: [
    {
      label: 'Sign in',
      endpoint: '/api/login/second-factor',
      fields: ['code', 'recovery_code', 'remember_device'],
      tokenAs: 'challenge',
    },
  ],
  done: 'You are signed in.',
};

/** A recovery code when one is given, else the TOTP code; null when neither is. */
function proofFrom(body: Record<string, unknown>): SecondFactorProof | null {
  const recovery = str(body['recovery_code']);
  const code = str(body['code']);

  if (recovery) return { kind: 'recovery-code', code: recovery };

  return code ? { kind: 'totp', code } : null;
}

export function twoFactorRoutes({ auth, csrf, options }: App): Route[] {
  return [
    // Settings, step 1: a pending secret, as a URI for a QR code and as text.
    {
      method: 'POST',
      path: '/api/2fa/enroll',
      handler: async ({ res, session, meta }) => {
        if (!session) return noSession(res);

        const result = await auth.twoFactor.enroll({ session, meta });

        if (!result.ok) return failure(res, result);

        return send(res, 200, { uri: result.value.uri, secret: result.value.secret });
      },
    },

    // Settings, step 2: the first code turns it on and returns the recovery
    // codes, once. Every other session of the user ends; this one is re-issued.
    {
      method: 'POST',
      path: '/api/2fa/confirm',
      handler: async ({ res, session, body, meta }) => {
        if (!session) return noSession(res);

        const result = await auth.twoFactor.confirmEnrollment({
          session,
          code: str(body['code']),
          revokeOtherSessions: true,
          meta,
        });

        if (!result.ok) return failure(res, result);

        const { recoveryCodes, session: issued } = result.value;

        if (!issued) return send(res, 200, { recoveryCodes });

        return csrf.signedIn(res, issued.cookie, issued.session, { recoveryCodes });
      },
    },

    {
      method: 'GET',
      path: '/api/2fa/status',
      handler: async ({ res, session }) => {
        if (!session) return noSession(res);

        const result = await auth.twoFactor.status(session);

        return result.ok ? send(res, 200, { status: result.value }) : failure(res, result);
      },
    },

    // Finishes a login that answered `challenge`: a code, a recovery code, or
    // (with neither) the trusted-device cookie of a device the user chose to remember.
    {
      method: 'POST',
      path: '/api/login/second-factor',
      handler: async ({ req, res, body, meta }) => {
        const proof: ChallengeProof = proofFrom(body) ?? {
          kind: 'trusted-device',
          token: auth.twoFactor.readTrustedDeviceToken(req.headers.cookie),
        };

        const result = await auth.twoFactor.verifyChallenge({
          challenge: str(body['challenge']),
          proof,
          rememberDevice: body['remember_device'] === true,
          meta,
        });

        if (!result.ok) return failure(res, result);

        const { session: issued, trustedDevice, recoveryCodes } = result.value;

        return csrf.signedIn(
          res,
          issued.cookie,
          issued.session,
          recoveryCodes ? { recoveryCodes } : {},
          [issued.deviceCookie, ...(trustedDevice ? [trustedDevice.cookie] : [])],
        );
      },
    },

    // Step-up: the code prompt behind a `second_factor_required` answer. The
    // proof is held by the session for a short window, so the retry needs no code.
    {
      method: 'POST',
      path: '/api/2fa/step-up',
      handler: async ({ res, session, body, meta }) => {
        if (!session) return noSession(res);

        const proof = proofFrom(body);

        if (!proof)
          return failure(res, { ok: false, code: 'invalid_second_factor', reason: 'no_proof' });

        const result = await auth.twoFactor.stepUp({ session, proof, meta });

        return result.ok ? send(res, 200, { until: result.value.expiresAt }) : failure(res, result);
      },
    },

    // A new set of recovery codes; every old one dies. Needs a step-up.
    {
      method: 'POST',
      path: '/api/2fa/recovery-codes',
      handler: async ({ res, session, meta }) => {
        if (!session) return noSession(res);

        const result = await auth.twoFactor.regenerateRecoveryCodes({ session, meta });

        return result.ok
          ? send(res, 200, { recoveryCodes: result.value.recoveryCodes })
          : failure(res, result);
      },
    },

    // Turns the factor off. Needs a step-up.
    {
      method: 'POST',
      path: '/api/2fa/disable',
      handler: async ({ res, session, meta }) => {
        if (!session) return noSession(res);

        const result = await auth.twoFactor.disable({ session, meta });

        return result.ok
          ? send(res, 200, { disabled: result.value.disabled })
          : failure(res, result);
      },
    },

    {
      method: 'GET',
      path: '/sign-in/second-factor',
      // `returnTo` goes through the core's `safeReturnTo`: a path on this
      // origin, or the fallback `/`. The page checks it again before it
      // navigates.
      handler: ({ res, url }) => {
        const returnTo = url.searchParams.get('returnTo');

        const redirectTo =
          returnTo === null
            ? null
            : safeReturnTo(returnTo, { origin: options.origin, fallback: '/' });

        return sendPage(res, (nonce) =>
          renderPage(
            redirectTo ? { ...SECOND_FACTOR_PAGE, redirectTo } : SECOND_FACTOR_PAGE,
            nonce,
          ),
        );
      },
    },
  ];
}
