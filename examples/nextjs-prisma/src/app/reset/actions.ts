'use server';

import { redirect } from 'next/navigation';
import type { ActionState } from '@/app/action-form';
import { auth, nextAuth } from '@/lib/auth';
import { field } from '@/lib/form';

export const requestReset = nextAuth.action(
  async ({ meta }, _previous: ActionState, form: FormData): Promise<ActionState> => {
    const result = await auth.requestPasswordReset({
      email: field(form, 'email'),
      meta,
    });

    if (!result.ok) return { ok: false, code: result.code };

    // The same answer for an unknown address: no account enumeration.
    return { ok: true, message: 'If an account uses that address, a reset link is on its way.' };
  },
  { session: 'optional' },
);

export const resetPassword = nextAuth.action(
  async ({ meta }, _previous: ActionState, form: FormData): Promise<ActionState> => {
    const result = await auth.resetPassword({
      token: field(form, 'token'),
      password: field(form, 'password'),
      meta,
    });

    if (!result.ok) return { ok: false, code: result.code };

    // The reset signed every session of the account out: sign in again.
    redirect('/login');
  },
  { session: 'optional' },
);
