'use server';

import { headers } from 'next/headers';
import { redirect } from 'next/navigation';
import { auth, nextAuth } from '../../../lib/auth';

// The screen after `login` answered a challenge: the form carries the
// challenge in a hidden field, plus a code from the authenticator app, a
// recovery code, or nothing when the browser holds a remembered device.
export const secondFactor = nextAuth.action(
  async ({ setSession, meta }, _previous: unknown, form: FormData) => {
    const code = String(form.get('code') ?? '');
    const recoveryCode = String(form.get('recoveryCode') ?? '');
    const cookieHeader = (await headers()).get('cookie');

    const proof =
      recoveryCode !== ''
        ? ({ kind: 'recovery-code', code: recoveryCode } as const)
        : code !== ''
          ? ({ kind: 'totp', code } as const)
          : ({
              kind: 'trusted-device',
              token: auth.twoFactor.readTrustedDeviceToken(cookieHeader),
            } as const);

    const result = await auth.twoFactor.verifyChallenge({
      challenge: String(form.get('challenge') ?? ''),
      proof,
      rememberDevice: form.get('rememberDevice') === 'on',
      meta,
    });

    // One answer for every refusal: the reason is in your audit log.
    if (!result.ok) return { ok: false as const, code: result.code };

    // The session cookie, a CSRF cookie bound to it and, when the user ticked
    // "remember this device", the remembered device's cookie.
    setSession(result.value.session, { trustedDevice: result.value.trustedDevice });

    // Set only when this challenge was an enrollment: show them once.
    if (result.value.recoveryCodes) {
      return { ok: true as const, recoveryCodes: result.value.recoveryCodes };
    }

    redirect('/account');
  },
  { session: 'optional' },
);
