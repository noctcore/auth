'use server';

import { redirect } from 'next/navigation';
import { auth, nextAuth } from '../../nextjs/lib/auth';

// A wrapped action refuses a session that owes an action unless its
// `allowActions` names one of them (one with `session: 'optional'` gets
// `signedIn: null` instead). Sign-out stays open to every action.
export const signOut = nextAuth.action(
  async ({ signOut }, _previous: unknown, _form: FormData) => {
    await signOut();
    redirect('/login');
  },
  { allowActions: ['*'] },
);

export const changePassword = nextAuth.action(
  async ({ signedIn, setSession, meta }, _previous: unknown, form: FormData) => {
    const result = await auth.changePassword({
      session: signedIn.session,
      currentPassword: String(form.get('currentPassword') ?? ''),
      newPassword: String(form.get('newPassword') ?? ''),
      meta,
    });

    // `password_unchanged` when the new password is the current one.
    if (!result.ok) return { ok: false as const, code: result.code };

    // Every other session ended; this one is re-issued without the action.
    setSession(result.value);
    redirect('/account');
  },
  { allowActions: ['change-password'] },
);
