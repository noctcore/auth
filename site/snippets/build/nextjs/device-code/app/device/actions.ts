'use server';

import { approveLogin, denyLogin, lookupLogin } from '../../../../device-code/routes';
import { auth, nextAuth } from '../../lib/auth';

// The approval page's three actions. The user is signed in and sends the
// cookie, so they sit behind the session and CSRF checks like any other
// action, and `freshAuth` asks for a recent password proof before an approval.
export const lookup = nextAuth.action(
  async ({ signedIn, meta }, _previous: unknown, form: FormData) => {
    const reply = await lookupLogin(
      auth,
      signedIn.session,
      { user_code: String(form.get('userCode') ?? '') },
      meta,
    );

    return { status: reply.status, body: reply.body };
  },
);

export const approve = nextAuth.action(
  async ({ signedIn, meta }, _previous: unknown, form: FormData) => {
    const reply = await approveLogin(
      auth,
      signedIn.session,
      {
        user_code: String(form.get('userCode') ?? ''),
        // The checkbox is its own, unchecked box: only a literal true goes on.
        started_on_my_device: form.get('startedOnMyDevice') === 'on',
        second_factor: String(form.get('secondFactor') ?? ''),
      },
      meta,
    );

    // A confirmation only: the credential goes to the CLI's next poll.
    return { status: reply.status, body: reply.body };
  },
  { freshAuth: true },
);

export const deny = nextAuth.action(
  async ({ signedIn, meta }, _previous: unknown, form: FormData) => {
    const reply = await denyLogin(
      auth,
      signedIn.session,
      { user_code: String(form.get('userCode') ?? '') },
      meta,
    );

    return { status: reply.status, body: reply.body };
  },
);
