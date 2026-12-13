import { ROUTES } from '../../routes';
import { h, replace } from '../dom';
import { createForm } from '../form';
import { holdChallenge, pendingChallenge } from '../session';
import { tellOtherTabs } from '../tabs';
import { api } from '../trpc';
import type { View } from '../view';

const NOTES = [
  {
    term: 'Challenge in memory',
    text: 'The challenge from the sign-in lives in a variable of this page, not in the URL or storage. A reload drops it, and the sign-in starts over.',
  },
  {
    term: 'Replay refused',
    text: 'The server stores the last accepted time step, so a code that was used once is refused, even inside its 30 seconds.',
  },
];

export const secondFactorView: View = {
  access: 'signed-out',
  render(context) {
    const pending = pendingChallenge();

    if (pending === null) {
      return {
        title: 'Two-step sign-in',
        files: ['src/client/views/second-factor.ts', 'src/server/router.ts (secondFactor)'],
        lead: 'This step has expired. Sign in again to get a new one.',
        body: [h('a', { class: 'button', href: ROUTES.signIn, 'data-route': true }, 'Sign in')],
        notes: NOTES,
      };
    }

    let method: 'totp' | 'recovery-code' = 'totp';

    const form = createForm({
      name: 'Second factor',
      fields: [
        {
          name: 'code',
          label: 'Code from your authenticator app',
          autocomplete: 'one-time-code',
          inputmode: 'numeric',
          maxlength: 64,
        },
        {
          name: 'rememberDevice',
          label: 'Remember this device for 30 days',
          type: 'checkbox',
        },
      ],
      submit: 'Continue',
      busy: 'Checking…',
      fieldFor: { invalid_second_factor: 'code' },
      // #region answer
      onSubmit: async (handle) => {
        await api.secondFactor.mutate({
          challenge: pending.challenge,
          method,
          code: handle.value('code'),
          rememberDevice: handle.checked('rememberDevice'),
        });

        holdChallenge(null);
        await context.refresh();
        tellOtherTabs('signed-in');
        context.navigate(ROUTES.account);
      },
      // #endregion answer
    });

    const input = form.form.querySelector<HTMLInputElement>('input[name="code"]');
    const label = form.form.querySelector('label');

    const lead = h(
      'p',
      { class: 'lead' },
      'Your password was right. Now enter the 6‑digit code your authenticator app shows.',
    );

    const toggle = h(
      'button',
      { type: 'button', class: 'link-button' },
      'Use a recovery code instead',
    );

    toggle.addEventListener('click', () => {
      method = method === 'totp' ? 'recovery-code' : 'totp';

      if (label !== null)
        replace(label, method === 'totp' ? 'Code from your authenticator app' : 'Recovery code');

      replace(
        lead,
        method === 'totp'
          ? 'Your password was right. Now enter the 6‑digit code your authenticator app shows.'
          : 'Your password was right. Now enter one of the recovery codes you saved. Each works once.',
      );

      if (input !== null) {
        input.inputMode = method === 'totp' ? 'numeric' : 'text';
        input.value = '';
        input.focus();
      }

      replace(
        toggle,
        method === 'totp' ? 'Use a recovery code instead' : 'Use your authenticator app instead',
      );
    });

    // Leaving drops the challenge held in memory, so sign-in starts clean.
    const startOver = h(
      'a',
      { href: ROUTES.signIn, 'data-route': true },
      'Start over from sign in',
    );

    startOver.addEventListener('click', () => {
      holdChallenge(null);
    });

    return {
      title: 'Two-step sign-in',
      files: ['src/client/views/second-factor.ts', 'src/server/router.ts (secondFactor)'],
      lead,
      body: [
        form.form,
        h('p', { class: 'aside-link' }, toggle),
        h('p', { class: 'aside-link' }, startOver),
      ],
      notes: NOTES,
    };
  },
};
