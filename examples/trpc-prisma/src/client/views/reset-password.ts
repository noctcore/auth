import { ROUTES } from '../../routes';
import { h } from '../dom';
import { describeError } from '../errors';
import { createForm, password, type FieldSpec } from '../form';
import { takeFragmentToken } from '../fragment';
import { forgetUser } from '../session';
import { tellOtherTabs } from '../tabs';
import { api } from '../trpc';
import type { View } from '../view';

const NOTES = [
  {
    term: 'Token from the fragment',
    text: 'The page reads the token after the #, keeps it in memory and removes it from the address bar. It travels to the server only in the body of a POST.',
  },
  {
    term: 'Referrer-Policy: no-referrer',
    text: 'Set on every response, so neither this page nor any request it makes tells another site where it came from.',
  },
  {
    term: 'Checked, not spent',
    text: 'Opening the page checks the link without using it up. Only setting the new password spends it, and that ends every session of the account.',
  },
];

function brokenLink(lead: string) {
  return {
    title: 'Choose a new password',
    files: [
      'src/client/views/reset-password.ts',
      'src/client/fragment.ts',
      'src/server/router.ts (resetPassword)',
    ],
    lead,
    body: [
      h(
        'a',
        { class: 'button', href: ROUTES.forgotPassword, 'data-route': true },
        'Get a new link',
      ),
    ],
    notes: NOTES,
  };
}

export const resetPasswordView: View = {
  access: 'any',
  async render(context) {
    const token = takeFragmentToken();

    if (token === null)
      return brokenLink(
        'This link is incomplete. Open the link from the mail again, or ask for a new one.',
      );

    let link: { secondFactorRequired: boolean };

    try {
      link = await api.inspectPasswordReset.mutate({ token });
    } catch (error) {
      return brokenLink(describeError(error).message);
    }

    const fields: FieldSpec[] = [
      {
        name: 'password',
        label: 'New password',
        type: 'password',
        autocomplete: 'new-password',
        hint: 'At least 12 characters.',
      },
    ];

    if (link.secondFactorRequired)
      fields.push({
        name: 'secondFactor',
        label: 'Code from your authenticator app',
        autocomplete: 'one-time-code',
        inputmode: 'numeric',
        hint: 'Two-step sign-in is on for this account, so a reset needs a code too.',
        maxlength: 64,
      });

    const form = createForm({
      name: 'Set the new password',
      fields,
      submit: 'Set new password',
      busy: 'Saving…',
      fieldFor: {
        weak_password: 'password',
        password_too_long: 'password',
        breached_password: 'password',
        invalid_second_factor: 'secondFactor',
        second_factor_required: 'secondFactor',
      },
      onSubmit: async (handle) => {
        const code = handle.value('secondFactor');

        await api.resetPassword.mutate({
          token,
          password: password(handle, 'password'),
          ...(code === '' ? {} : { secondFactor: code }),
        });

        // Every session of the account ended, this browser's included.
        forgetUser();
        tellOtherTabs('signed-out');
        await context.refresh();
        context.navigate(ROUTES.signIn, 'Your password is changed. Sign in with the new one.');
      },
    });

    return {
      title: 'Choose a new password',
      files: [
        'src/client/views/reset-password.ts',
        'src/client/fragment.ts',
        'src/server/router.ts (resetPassword)',
      ],
      lead: 'Setting it signs you out everywhere, on every device.',
      body: [
        form.form,
        h(
          'p',
          { class: 'aside-link' },
          h('a', { href: ROUTES.signIn, 'data-route': true }, 'Back to sign in'),
        ),
      ],
      notes: NOTES,
    };
  },
};
