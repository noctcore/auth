'use server';

import { revalidatePath } from 'next/cache';
import { redirect } from 'next/navigation';
import { auth, nextAuth } from '../../lib/auth';

// Every export of a 'use server' file is an endpoint: wrap each one. These
// need a session (the default) and the CSRF token from the form.
export const signOut = nextAuth.action(
  async ({ signOut }, _previous: unknown, _form: FormData) => {
    // Ends the session in the store, clears its cookie and starts a fresh
    // pre-session with a CSRF token bound to it.
    await signOut();
    redirect('/login');
  },
  // Open to a session that owes an action (Build, "Required actions").
  { allowActions: ['*'] },
);

export const revokeSession = nextAuth.action(
  async ({ signedIn, meta }, _previous: unknown, form: FormData) => {
    // Another device needs a fresh password proof by default; a handle that
    // names none of the caller's sessions answers { revoked: false }.
    const result = await auth.sessions.revoke({
      session: signedIn.session,
      handle: String(form.get('handle') ?? ''),
      meta,
    });

    if (!result.ok) return { ok: false as const, code: result.code };

    revalidatePath('/account');

    // result.value.sessionId is the store key: keep it on the server.
    return { ok: true as const, revoked: result.value.revoked };
  },
);
