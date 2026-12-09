'use server';

import type { ActionState } from '@/lib/action-state';
import { auth, nextAuth } from '@/lib/auth';
import { field } from '@/lib/form';
import { refused } from '@/lib/proof';

// Every export of a 'use server' file is a public POST endpoint: each one is
// wrapped, so the Origin, fetch metadata and CSRF token checks run first.
export const register = nextAuth.action(
  async ({ meta }, _previous: ActionState, form: FormData): Promise<ActionState> => {
    const result = await auth.register({
      email: field(form, 'email'),
      password: field(form, 'password'),
      meta,
    });

    if (!result.ok) return refused(result.code, null);

    // The same answer whether the address was free or taken: no account enumeration.
    return { ok: true, message: 'If that address was free, the account is ready: sign in.' };
  },
  { session: 'optional' },
);
