'use server';

import { redirect } from 'next/navigation';
import { PROOF_FIELDS, type ActionState } from '@/lib/action-state';
import { auth, nextAuth } from '@/lib/auth';
import { field } from '@/lib/form';
import { refused } from '@/lib/proof';

export const requestReset = nextAuth.action(
  async ({ meta }, _previous: ActionState, form: FormData): Promise<ActionState> => {
    const result = await auth.requestPasswordReset({
      email: field(form, 'email'),
      meta,
    });

    if (!result.ok) return refused(result.code, null);

    // The same answer for an unknown address: no account enumeration.
    return { ok: true, message: 'If an account uses that address, a reset link is on its way.' };
  },
  { session: 'optional' },
);

export const resetPassword = nextAuth.action(
  async ({ meta }, _previous: ActionState, form: FormData): Promise<ActionState> => {
    const secondFactor = field(form, PROOF_FIELDS.code).trim();

    const result = await auth.resetPassword({
      token: field(form, 'token'),
      password: field(form, 'password'),
      // An account with two-step sign-in needs its code too: a mailbox alone
      // does not take it over. `second_factor_required` opens the code prompt.
      ...(secondFactor === '' ? {} : { secondFactor }),
      meta,
    });

    if (!result.ok) return refused(result.code);

    // The reset signed every session of the account out: sign in again.
    redirect('/login');
  },
  { session: 'optional' },
);
