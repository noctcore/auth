'use server';

import type { ActionState } from '@/lib/action-state';
import { auth, nextAuth } from '@/lib/auth';
import { field } from '@/lib/form';
import { refused } from '@/lib/proof';

// A POST from the Confirm button, with the token from the link's fragment:
// never on page load, so a mail scanner that fetches the link verifies
// nothing. `optional`: the link also works on another device or after the
// session ended (`linkWithoutSession` in src/lib/auth.ts).
export const verifyEmailLink = nextAuth.action(
  async ({ signedIn, setSession, meta }, _previous: ActionState, form: FormData) => {
    const result = await auth.verifyEmailLink({
      token: field(form, 'token'),
      session: signedIn?.session ?? null,
      meta,
    });

    if (!result.ok) return refused(result.code, null);

    // Signed in as this account: the session was re-issued. Opened with no
    // session, the address is verified and nobody is signed in.
    const issued = result.value.session;

    if (issued !== null) setSession(issued);

    return {
      ok: true,
      message:
        issued === null
          ? 'Your address is confirmed. Sign in to carry on.'
          : 'Your address is confirmed.',
    } satisfies ActionState;
  },
  { session: 'optional' },
);
