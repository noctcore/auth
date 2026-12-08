'use server';

import { revalidatePath } from 'next/cache';
import { auth, nextAuth } from '../../../lib/auth';

// Unlinking needs a signed-in user with fresh authentication; the guard asks.
export const unlinkProvider = nextAuth.action(
  async ({ signedIn, meta }, _previous: unknown, form: FormData) => {
    const result = await auth.oauth.unlink({
      session: signedIn.session,
      provider: String(form.get('provider') ?? ''),
      meta,
    });

    // `last_sign_in_method`: no password and no other provider would be left.
    if (!result.ok) return { ok: false as const, code: result.code };

    revalidatePath('/account');

    return { ok: true as const };
  },
  { freshAuth: true },
);
