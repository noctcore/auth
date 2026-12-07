'use server';

import { revalidatePath } from 'next/cache';
import { redirect } from 'next/navigation';
import type { ActionState } from '@/app/action-form';
import { auth, nextAuth } from '@/lib/auth';
import { field } from '@/lib/form';

// These need a session (the default) and the CSRF token from the form.
export const signOut = nextAuth.action(
  async ({ signOut: end }, _previous: ActionState, _form: FormData): Promise<ActionState> => {
    // Ends the session in the store, clears its cookie and starts a fresh
    // pre-session with a CSRF token bound to it.
    await end();
    redirect('/login');
  },
);

export const revokeSession = nextAuth.action(
  async ({ signedIn, meta }, _previous: ActionState, form: FormData): Promise<ActionState> => {
    // Another device needs a fresh password proof (10 minutes by default); a
    // handle that names none of the caller's sessions answers { revoked: false }.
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
