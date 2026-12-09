'use server';

import { headers } from 'next/headers';
import { redirect } from 'next/navigation';
import type { ActionState } from '@/lib/action-state';
import { auth, nextAuth } from '@/lib/auth';
import { field } from '@/lib/form';
import { refused } from '@/lib/proof';
import { parseSecondFactorProof } from '@/lib/second-factor-proof';
import { passWithRememberedDevice } from '@/lib/two-factor';

/** What sign-in answers a user with two-step sign-in: the challenge the next form carries. */
export interface Challenge {
  readonly challenge: string;
}

// Even sign-in is wrapped: the CSRF check runs on every call (login CSRF
// included), and `optional` lets a caller with no session through.
export const login = nextAuth.action(
  async (
    { setSession, readDeviceToken, meta },
    _previous: ActionState<Challenge>,
    form: FormData,
  ): Promise<ActionState<Challenge>> => {
    const result = await auth.login({
      email: field(form, 'email'),
      password: field(form, 'password'),
      rememberMe: form.get('rememberMe') === 'on',
      deviceToken: readDeviceToken(),
      meta,
    });

    // The same code for an unknown email and a wrong password.
    if (!result.ok) return refused(result.code, null);

    // #region challenge
    if (result.value.kind === 'challenge') {
      const { challenge } = result.value;

      const remembered = await passWithRememberedDevice(
        challenge,
        (await headers()).get('cookie'),
        meta,
      );

      // No remembered device here: the page asks for a code, carrying the challenge.
      if (remembered === null) return { ok: true, value: { challenge } };

      setSession(remembered.session);
      redirect('/account');
    }
    // #endregion challenge

    // The session cookie, the new-device cookie and a CSRF cookie bound to
    // the new session, written as the core specifies them.
    setSession(result.value.session);
    redirect('/account');
  },
  { session: 'optional' },
);

// #region second-factor
// The step after a password, or after GitHub, for a user with two-step
// sign-in: a code from the authenticator app or a recovery code, and
// "remember this device" for the next 30 days.
export const secondFactor = nextAuth.action(
  async ({ setSession, meta }, _previous: ActionState, form: FormData): Promise<ActionState> => {
    const code = field(form, 'code').trim();

    const result = await auth.twoFactor.verifyChallenge({
      challenge: field(form, 'challenge'),
      proof: parseSecondFactorProof(code),
      rememberDevice: form.get('rememberDevice') === 'on',
      meta,
    });

    // One answer for every refusal: the reason is in the audit log.
    if (!result.ok) return refused(result.code, null);

    // The session cookie, a CSRF cookie bound to it and, when the box was
    // ticked, the remembered device's cookie. (`recoveryCodes` is set only
    // for an enrollment challenge or an imported code; this app has neither.)
    setSession(result.value.session, { trustedDevice: result.value.trustedDevice });
    redirect('/account');
  },
  { session: 'optional' },
);
// #endregion second-factor
