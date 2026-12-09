'use server';

import { redirect } from 'next/navigation';
import type { ActionState } from '@/app/ui/action-form';
import { auth, nextAuth } from '@/lib/auth';
import { field } from '@/lib/form';

// The token comes from the link's fragment, copied into the form by the page
// in the browser, and arrives here in the POST body only.
export const resetPassword = nextAuth.action(
  async ({ meta }, _previous: ActionState, form: FormData): Promise<ActionState> => {
    const result = await auth.resetPassword({
      token: field(form, 'token'),
      password: field(form, 'password'),
      meta,
    });

    if (!result.ok) return { ok: false, code: result.code };

    // The reset signed every session of the account out: sign in again.
    redirect('/login?notice=password-reset');
  },
  { session: 'optional' },
);
