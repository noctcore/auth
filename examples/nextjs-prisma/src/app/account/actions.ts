'use server';

import { revalidatePath } from 'next/cache';
import { redirect } from 'next/navigation';
import { PROOF_FIELDS, type ActionState } from '@/lib/action-state';
import { auth, config, nextAuth } from '@/lib/auth';
import { field } from '@/lib/form';
import { refused, withProof } from '@/lib/proof';
import { ROUTES } from '@/lib/routes';

// These need a session (the default) and the CSRF token from the form.
export const signOut = nextAuth.action(
  async ({ signOut: end }, _previous: ActionState, _form: FormData): Promise<ActionState> => {
    // Ends the session in the store, clears its cookie and starts a fresh
    // pre-session with a CSRF token bound to it.
    await end();
    redirect('/login');
  },
  // Open to a session whose account owes an action, so the user can always sign out.
  { allowActions: ['*'] },
);

export const revokeSession = nextAuth.action(
  async (context, _previous: ActionState, form: FormData): Promise<ActionState> => {
    // Another device needs a fresh password proof (FRESH_AUTH_AGE); a handle
    // that names none of the caller's sessions answers { revoked: false }.
    const result = await withProof(context, form, (session) =>
      auth.sessions.revoke({ session, handle: field(form, 'handle'), meta: context.meta }),
    );

    if (!result.ok) return result;

    revalidatePath(ROUTES.account);

    // result.value.sessionId is the store key: it stays on the server.
    return { ok: true, message: result.value.revoked ? 'Signed out.' : 'Nothing to sign out.' };
  },
);

export const revokeOtherSessions = nextAuth.action(
  async (context, _previous: ActionState, form: FormData): Promise<ActionState> => {
    const result = await withProof(context, form, (session) =>
      auth.sessions.revokeOthers({ session, meta: context.meta }),
    );

    if (!result.ok) return result;

    // This session is renewed too: its new cookie and CSRF token.
    context.setSession(result.value);
    revalidatePath(ROUTES.account);

    return { ok: true, message: 'Every other device is signed out.' };
  },
);

export const changePassword = nextAuth.action(
  async (
    { signedIn, setSession, meta },
    _previous: ActionState,
    form: FormData,
  ): Promise<ActionState> => {
    const currentPassword = field(form, 'currentPassword');
    const newPassword = field(form, 'newPassword');
    // With two-step sign-in on, a code from the prompt rides with the request.
    const secondFactor = field(form, PROOF_FIELDS.code).trim();
    let session = signedIn.session;

    const change = () =>
      auth.changePassword({
        session,
        currentPassword,
        newPassword,
        ...(secondFactor === '' ? {} : { secondFactor }),
        meta,
      });

    let result = await change();

    // The form already asked for the current password: use it as the fresh
    // proof instead of asking for it a second time. Re-entering it renews
    // the session, so the change (and its code) runs on the new one.
    if (!result.ok && result.code === 'fresh_auth_required') {
      const renewed = await auth.reauthenticate({ session, password: currentPassword, meta });

      if (!renewed.ok) return refused(renewed.code, null);

      setSession(renewed.value);
      session = renewed.value.session;
      result = await change();
    }

    // `second_factor_required` opens the code prompt.
    if (!result.ok) return refused(result.code);

    // Every other device is signed out, and this session is renewed.
    setSession(result.value);

    return { ok: true, message: 'Password changed. Every other device is signed out.' };
  },
);

export const requestEmailVerification = nextAuth.action(
  async ({ signedIn, meta }, _previous: ActionState, _form: FormData): Promise<ActionState> => {
    const result = await auth.requestEmailVerification({ session: signedIn.session, meta });

    if (!result.ok) return refused(result.code, null);

    return {
      ok: true,
      message:
        config.emailVerification === 'code'
          ? 'A code is on its way. Enter it below.'
          : 'A link is on its way. Open it from the mail to confirm.',
    };
  },
);

// #region verify-email-code
export const verifyEmailCode = nextAuth.action(
  async ({ signedIn, setSession, meta }, _previous: ActionState, form: FormData) => {
    const result = await auth.verifyEmailCode({
      session: signedIn.session,
      code: field(form, 'code').trim(),
      meta,
    });

    if (!result.ok) return refused(result.code, null);

    // The session is re-issued with the verified address.
    if (result.value.session !== null) setSession(result.value.session);

    revalidatePath(ROUTES.account);

    return { ok: true, message: 'Your address is confirmed.' } satisfies ActionState;
  },
);
// #endregion verify-email-code
