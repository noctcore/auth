'use server';

import { redirect } from 'next/navigation';
import type { ActionState } from '@/app/ui/action-form';
import { auth, nextAuth } from '@/lib/auth';
import { field } from '@/lib/form';

// Even sign-in is wrapped: the CSRF check runs on every call (login CSRF
// included), and `optional` lets a caller with no session through.
export const login = nextAuth.action(
  async (
    { setSession, readDeviceToken, meta },
    _previous: ActionState,
    form: FormData,
  ): Promise<ActionState> => {
    const email = field(form, 'email');

    // An empty address is a typing slip, said on its field. It reads no
    // account, so it tells nothing about who signed up.
    if (email.trim() === '') return { ok: false, code: 'invalid_email' };

    const result = await auth.login({
      email,
      password: field(form, 'password'),
      rememberMe: form.get('rememberMe') === 'on',
      deviceToken: readDeviceToken(),
      meta,
    });

    // The same code for an unknown email and a wrong password.
    if (!result.ok) return { ok: false, code: result.code };

    // This app runs no second-factor plugin, so a challenge never comes back.
    if (result.value.kind !== 'session') return { ok: false, code: 'second_factor_required' };

    // The session cookie, the trusted-device cookie and a CSRF cookie bound
    // to the new session, written as the core specifies them. The redirect
    // target is a fixed path, never a value from the request.
    setSession(result.value.session);
    redirect('/account');
  },
  { session: 'optional' },
);
