import { ROUTES } from '../../routes';
import { h } from '../dom';
import { createForm, password } from '../form';
import { holdChallenge } from '../session';
import { tellOtherTabs } from '../tabs';
import { api } from '../trpc';
import type { View } from '../view';

export const signInView: View = {
  access: 'signed-out',
  render(context) {
    const form = createForm({
      name: 'Sign in',
      fields: [
        { name: 'email', label: 'Email', type: 'email', autocomplete: 'username', maxlength: 320 },
        { name: 'password', label: 'Password', type: 'password', autocomplete: 'current-password' },
        { name: 'rememberMe', label: 'Keep me signed in on this device', type: 'checkbox' },
      ],
      submit: 'Sign in',
      busy: 'Signing in…',
      onSubmit: async (handle) => {
        // #region challenge
        const result = await api.login.mutate({
          email: handle.value('email'),
          password: password(handle, 'password'),
          rememberMe: handle.checked('rememberMe'),
        });

        if (result.kind === 'challenge') {
          // In memory only: the challenge never goes into the URL or storage.
          holdChallenge({ challenge: result.challenge, methods: result.methods });
          context.navigate(ROUTES.secondFactor);

          return;
        }

        await context.refresh();
        tellOtherTabs('signed-in');
        context.navigate(ROUTES.account);
        // #endregion challenge
      },
    });

    return {
      title: 'Sign in',
      files: ['src/client/views/sign-in.ts', 'src/client/trpc.ts', 'src/server/router.ts (login)'],
      body: [
        form.form,
        h(
          'p',
          { class: 'aside-link' },
          h('a', { href: ROUTES.forgotPassword, 'data-route': true }, 'Forgot your password?'),
        ),
        h(
          'p',
          { class: 'aside-link' },
          'New here? ',
          h('a', { href: ROUTES.register, 'data-route': true }, 'Create an account'),
        ),
      ],
      notes: [
        {
          term: 'Mutations one per request',
          text: 'The client sends mutations through `httpLink` (`splitLink`), never a streamed batch, so the `Set-Cookie` of a sign-in reaches the browser. The session cookie is `HttpOnly`: this page never sees it.',
        },
        {
          term: 'No account enumeration',
          text: 'An unknown address and a wrong password get the same code, `invalid_credentials`, and the same sentence.',
        },
        {
          term: 'Second factor',
          text: 'With two-step sign-in on, the answer is a challenge instead of a session. The next screen answers it with a code.',
        },
      ],
    };
  },
};
