'use server';

import { revalidatePath } from 'next/cache';
import { redirect } from 'next/navigation';
import { auth, nextAuth } from '../../../lib/auth';

// Linking starts in a Server Action: write the state cookie with setCookie,
// then send the browser to the provider's authorization URL.
export const linkProvider = nextAuth.action(
  async ({ signedIn, setCookie, meta }, _previous: unknown, form: FormData) => {
    const result = await auth.oauth.authorizeLink({
      session: signedIn.session,
      provider: String(form.get('provider') ?? ''),
      meta,
    });

    if (!result.ok) return { ok: false as const, code: result.code };

    // Writes the state cookie with the core's exact attributes (__Host-, Secure, HttpOnly, SameSite, Path, Max-Age).
    setCookie(result.value.cookie);
    redirect(result.value.url);
  },
  { freshAuth: true },
);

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
