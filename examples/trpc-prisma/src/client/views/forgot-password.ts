import { ROUTES } from '../../routes';
import { h } from '../dom';
import { createForm } from '../form';
import { api } from '../trpc';
import type { View } from '../view';

export const forgotPasswordView: View = {
  access: 'any',
  render() {
    const form = createForm({
      name: 'Send a reset link',
      fields: [
        { name: 'email', label: 'Email', type: 'email', autocomplete: 'email', maxlength: 320 },
      ],
      submit: 'Send reset link',
      busy: 'Sending…',
      fieldFor: { invalid_email: 'email' },
      onSubmit: async (handle) => {
        await api.requestPasswordReset.mutate({ email: handle.value('email') });

        handle.status(
          'If an account uses this address, a reset link is on its way. It works for one hour.',
        );
      },
    });

    return {
      title: 'Reset your password',
      files: ['src/client/views/forgot-password.ts', 'src/server/router.ts (requestPasswordReset)'],
      lead: 'We will mail a link that lets you choose a new password.',
      body: [
        form.form,
        h(
          'p',
          { class: 'aside-link' },
          h('a', { href: ROUTES.signIn, 'data-route': true }, 'Back to sign in'),
        ),
      ],
      notes: [
        {
          term: 'Same answer, same time',
          text: 'Known or not, every address gets this reply. The mail is sent off the request path, so the response time does not tell either.',
        },
        {
          term: 'Mail in this kit',
          text: 'The demo mailer prints each mail in the server terminal, or appends it to the file in `MAIL_OUTBOX`: open the link or copy the code from there.',
        },
        {
          term: 'Token in the fragment',
          text: 'The link puts its token after the #. Browsers never send that part to a server, so it stays out of access logs and proxies.',
        },
      ],
    };
  },
};
