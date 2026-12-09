import { ROUTES } from '../../routes';
import { h, replace } from '../dom';
import { describeError } from '../errors';
import { takeFragmentToken } from '../fragment';
import { api } from '../trpc';
import type { View } from '../view';

const NOTES = [
  {
    term: 'Nothing happens on load',
    text: 'Mail scanners and link previews open links before people do. Loading this page verifies nothing: the address is confirmed only by the POST the button sends.',
  },
  {
    term: 'Token from the fragment',
    text: 'The token sits after the #, so the GET a scanner sends never carries it. The page takes it out of the address bar as soon as it reads it.',
  },
  {
    term: 'Works on another device',
    text: 'Opened where you are signed in as this account, the session is renewed. Opened anywhere else, the address is confirmed, every session of the account ends and nobody is signed in.',
  },
];

const FILES = ['src/client/views/verify-email.ts', 'src/server/router.ts (verifyEmailLink)'];

export const verifyEmailView: View = {
  access: 'any',
  render(context) {
    const token = takeFragmentToken();

    if (token === null) {
      return {
        title: 'Confirm your email address',
        lead: 'This link is incomplete. Open the link from the mail again, or send a new one from your account.',
        body: [],
        notes: NOTES,
        files: FILES,
      };
    }

    const lead = h(
      'p',
      { class: 'lead' },
      'One click and this address is confirmed for your account.',
    );

    // #region confirm-on-click
    const button = h('button', { type: 'button', class: 'button' }, 'Confirm my address');
    const actions = h('div', { class: 'form-actions' }, button);
    const result = h('div', { role: 'status', class: 'form-status' });
    const error = h('div', { role: 'alert', class: 'form-error' });

    button.addEventListener('click', () => {
      button.disabled = true;
      button.setAttribute('aria-busy', 'true');
      replace(error);

      api.verifyEmailLink
        .mutate({ token })
        .then(async ({ signedIn }) => {
          await context.refresh();

          const next = signedIn
            ? h('a', { href: ROUTES.account, 'data-route': true }, 'Go to your account')
            : h('a', { href: ROUTES.signIn, 'data-route': true }, 'Sign in to continue');

          actions.remove();

          replace(
            lead,
            signedIn
              ? 'Your session was renewed with the confirmed address.'
              : 'Every session of this account was ended, so sign in again where you use it.',
          );

          replace(result, 'Your address is confirmed. ', next);
          // The button that had focus is gone: hand focus to the way on.
          next.focus();
        })
        .catch((problem: unknown) => {
          button.disabled = false;
          button.removeAttribute('aria-busy');
          replace(error, describeError(problem).message);
        });
    });
    // #endregion confirm-on-click

    return {
      title: 'Confirm your email address',
      body: [lead, actions, error, result],
      notes: NOTES,
      files: FILES,
    };
  },
};
