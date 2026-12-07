'use server';

import { redirect } from 'next/navigation';
import { auth, nextAuth } from '../../lib/auth';

// A Server Action is a public POST endpoint, so even sign-in is wrapped: the
// CSRF check runs on every call (login CSRF included), and `optional` lets a
// caller with no session through.
export const login = nextAuth.action(
  async ({ setSession, readDeviceToken, meta }, _previous: unknown, form: FormData) => {
    const result = await auth.login({
      email: String(form.get('email') ?? ''),
      password: String(form.get('password') ?? ''),
      rememberMe: form.get('rememberMe') === 'on',
      deviceToken: readDeviceToken(),
      meta,
    });

    // The same code for an unknown email and a wrong password.
    if (!result.ok) return { ok: false as const, code: result.code };

    // With the two-factor plugin: no session yet, ask for the second factor.
    if (result.value.kind === 'challenge') {
      return { ok: true as const, challenge: result.value.challenge, methods: result.value.methods };
    }

    // Writes the session cookie, the trusted-device cookie and a CSRF cookie
    // bound to the new session.
    setSession(result.value.session);
    redirect('/account');
  },
  { session: 'optional' },
);
