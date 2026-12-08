import { ROUTES } from '../../routes';
import { append, h } from '../dom';
import { createForm, password } from '../form';
import { api } from '../trpc';
import type { View } from '../view';

export const registerView: View = {
  access: 'signed-out',
  render() {
    const form = createForm({
      name: 'Create account',
      fields: [
        { name: 'email', label: 'Email', type: 'email', autocomplete: 'email', maxlength: 320 },
        {
          name: 'password',
          label: 'Password',
          type: 'password',
          autocomplete: 'new-password',
          hint: 'At least 12 characters. A short sentence works well.',
        },
      ],
      submit: 'Create account',
      busy: 'Creating account…',
      fieldFor: {
        invalid_email: 'email',
        email_not_ascii: 'email',
        email_domain_not_allowed: 'email',
        weak_password: 'password',
        password_too_long: 'password',
        breached_password: 'password',
      },
      onSubmit: async (handle) => {
        await api.register.mutate({
          email: handle.value('email'),
          password: password(handle, 'password'),
        });

        // The form is done with: the answer and the way on take its place. The
        // region is in the page before its text, so a screen reader reads it.
        const signIn = h(
          'a',
          { class: 'button', href: ROUTES.signIn, 'data-route': true },
          'Sign in',
        );

        const done = h('div', { class: 'done', role: 'status' });

        handle.form.replaceWith(done);

        requestAnimationFrame(() => {
          append(
            done,
            h(
              'p',
              {},
              'Done. If this address can be used, a confirmation mail is on its way and you can sign in now.',
            ),
            h('p', { class: 'hint' }, 'In this kit the mail is printed in the server terminal.'),
            signIn,
          );

          signIn.focus();
        });
      },
    });

    return {
      title: 'Create an account',
      files: ['src/client/views/register.ts', 'src/server/router.ts (register)'],
      lead: 'An email address and a password. You can add a second step later.',
      body: [
        form.form,
        h(
          'p',
          { class: 'aside-link' },
          'Already registered? ',
          h('a', { href: ROUTES.signIn, 'data-route': true }, 'Sign in'),
        ),
      ],
      notes: [
        {
          term: 'One answer for every address',
          text: 'A new address and one that already has an account get the same reply, so this form cannot be used to find out who is registered. The owner of a taken address gets a mail instead.',
        },
        {
          term: 'CSRF token in a header',
          text: 'The first query handed the page a readable `csrf` cookie. Every mutation copies it into `x-csrf-token`; a form on another site cannot set that header.',
        },
        {
          term: 'Mail in this kit',
          text: 'The demo mailer prints each mail in the server terminal, or appends it to the file in `MAIL_OUTBOX`: open the link or copy the code from there.',
        },
      ],
    };
  },
};
