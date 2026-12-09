'use server';

import type { ActionState } from '@/app/ui/action-form';
import { auth, nextAuth } from '@/lib/auth';
import { field } from '@/lib/form';

// Every export of a 'use server' file is a public POST endpoint: each one is
// wrapped, so the Origin, fetch metadata and CSRF token checks run first.
export const register = nextAuth.action(
  async ({ meta }, _previous: ActionState, form: FormData): Promise<ActionState> => {
    const result = await auth.register({
      email: field(form, 'email'),
      password: field(form, 'password'),
      meta,
    });

    if (!result.ok) return { ok: false, code: result.code };

    // The same answer whether the address was free or taken: no account
    // enumeration. A new account gets a verification link; a taken address
    // gets a mail saying it already has one.
    return { ok: true };
  },
  { session: 'optional' },
);
