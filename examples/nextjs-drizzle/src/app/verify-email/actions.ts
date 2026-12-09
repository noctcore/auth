'use server';

import type { ActionState } from '@/app/ui/action-form';
import { auth, nextAuth } from '@/lib/auth';
import { field } from '@/lib/form';
import { CONFIRMED } from '@/lib/messages';

// Called by the button on the page the mail links to, with the token from its
// fragment: a POST from a click, never on page load, so a mail scanner that
// fetches the link verifies nothing. `optional`: the link also works on
// another device, or after the session ended.
export const verifyEmail = nextAuth.action(
  async (
    { signedIn, setSession, meta },
    _previous: ActionState,
    form: FormData,
  ): Promise<ActionState> => {
    const result = await auth.verifyEmailLink({
      token: field(form, 'token'),
      session: signedIn?.session ?? null,
      meta,
    });

    if (!result.ok) return { ok: false, code: result.code };

    // Signed in as this account: the session was re-issued, with a CSRF
    // cookie bound to it. Opened with no session (or another account's), the
    // address is verified and nobody is signed in.
    const issued = result.value.session;

    if (issued) setSession(issued);

    return { ok: true, message: issued ? CONFIRMED.signedIn : CONFIRMED.signedOut };
  },
  { session: 'optional' },
);
