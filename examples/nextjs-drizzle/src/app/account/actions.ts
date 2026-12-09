'use server';

import type { CookieSpec } from '@noctcore/auth';
import { oauthFlows } from '@noctcore/auth/oauth';
import { revalidatePath } from 'next/cache';
import { cookies } from 'next/headers';
import { redirect } from 'next/navigation';
import type { ActionState } from '@/app/ui/action-form';
import { auth, nextAuth } from '@/lib/auth';
import { field } from '@/lib/form';
import { githubAuthorizeQuery } from '@/lib/redirect';

// These need a session (the default) and the CSRF token from the form.

export const signOut = nextAuth.action(
  async ({ signOut: end }, _previous: ActionState, _form: FormData): Promise<ActionState> => {
    // Ends the session in the store, clears its cookie and starts a fresh
    // pre-session with a CSRF token bound to it.
    await end();
    redirect('/login?notice=signed-out');
  },
);

export const revokeSession = nextAuth.action(
  async ({ signedIn, meta }, _previous: ActionState, form: FormData): Promise<ActionState> => {
    // Another device needs a fresh password proof (10 minutes here); a handle
    // that names none of the caller's sessions answers { revoked: false }.
    const result = await auth.sessions.revoke({
      session: signedIn.session,
      handle: field(form, 'handle'),
      meta,
    });

    if (!result.ok) return { ok: false, code: result.code };

    revalidatePath('/account');

    // result.value.sessionId is the store key: it stays on the server.
    return { ok: true, message: result.value.revoked ? 'Signed out.' : 'Nothing to sign out.' };
  },
);

export const resendVerification = nextAuth.action(
  async ({ signedIn, meta }, _previous: ActionState, _form: FormData): Promise<ActionState> => {
    const result = await auth.requestEmailVerification({ session: signedIn.session, meta });

    if (!result.ok) return { ok: false, code: result.code };

    return {
      ok: true,
      message: result.value.sent
        ? 'A new link is on its way.'
        : 'This address is already confirmed.',
    };
  },
);

export const reauthenticate = nextAuth.action(
  async (
    { signedIn, setSession, meta },
    _previous: ActionState,
    form: FormData,
  ): Promise<ActionState> => {
    // A new session (rotation) with a fresh credential proof: the old cookie
    // and the CSRF token bound to it stop working, so both are written again.
    const result = await auth.reauthenticate({
      session: signedIn.session,
      password: field(form, 'password'),
      meta,
    });

    if (!result.ok) return { ok: false, code: result.code };

    setSession(result.value);
    revalidatePath('/account');

    return { ok: true, message: 'Password confirmed.' };
  },
);

/** A core cookie written through `cookies().set`, attributes as the core specifies them. */
async function writeCookie(cookie: CookieSpec): Promise<void> {
  const { httpOnly, secure, sameSite, path, maxAge } = cookie.attributes;

  (await cookies()).set(cookie.name, cookie.value, {
    httpOnly,
    secure,
    sameSite,
    path,
    ...(maxAge === undefined ? {} : { maxAge }),
  });
}

export const linkGitHub = nextAuth.action(
  async ({ signedIn, meta }, _previous: ActionState, _form: FormData): Promise<ActionState> => {
    const flows = oauthFlows(auth);

    if (!flows) return { ok: false, code: 'forbidden' };

    const result = await flows.authorizeLink({
      session: signedIn.session,
      provider: 'github',
      meta,
    });

    // `email_unverified`, `oauth_account_in_use` and the like; the guard already asked for a fresh proof.
    if (!result.ok) return { ok: false, code: result.code };

    // The state cookie binds the flow to this browser; then on to GitHub,
    // whose callback (src/app/auth/oauth/[provider]/callback) finishes it.
    await writeCookie(result.value.cookie);
    redirect(`https://github.com/login/oauth/authorize${githubAuthorizeQuery(result.value.url)}`);
  },
  { freshAuth: true },
);

export const unlinkGitHub = nextAuth.action(
  async ({ signedIn, meta }, _previous: ActionState, _form: FormData): Promise<ActionState> => {
    const flows = oauthFlows(auth);

    if (!flows) return { ok: false, code: 'forbidden' };

    const result = await flows.unlink({ session: signedIn.session, provider: 'github', meta });

    // `last_sign_in_method`: no password and no other provider would be left.
    if (!result.ok) return { ok: false, code: result.code };

    revalidatePath('/account');

    return { ok: true, message: 'GitHub is unlinked.' };
  },
  { freshAuth: true },
);
