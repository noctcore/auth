// The answer to `fresh_auth_required`: ask for the password right where the
// action was, prove it with `reauthenticate` (which rotates the session and
// its CSRF token), then run the action again. No modal, no page change.
import { h, replace } from './dom';
import { createForm, password } from './form';
import { api, authCode } from './trpc';

/**
 * Runs `action`. When the server wants a fresh password proof first, shows
 * the prompt in `slot` and runs the action again once it is given; the
 * returned promise settles when the action is done or the prompt is shown.
 */
export async function withFreshAuth(slot: HTMLElement, action: () => Promise<void>): Promise<void> {
  try {
    await action();
    replace(slot);
  } catch (error) {
    if (authCode(error) !== 'fresh_auth_required') throw error;

    const prompt = createForm({
      name: 'Confirm your password',
      fields: [
        {
          name: 'password',
          label: 'Current password',
          type: 'password',
          autocomplete: 'current-password',
        },
      ],
      submit: 'Confirm and continue',
      busy: 'Confirming…',
      fieldFor: { invalid_credentials: 'password' },
      onSubmit: async (form) => {
        await api.reauthenticate.mutate({ password: password(form, 'password') });
        await action();
        replace(slot);
      },
    });

    replace(
      slot,
      h(
        'div',
        { class: 'reauth' },
        h('p', { class: 'reauth-title' }, 'Confirm it is you'),
        h('p', { class: 'hint' }, 'This change needs a password entered in the last few minutes.'),
        prompt.form,
      ),
    );

    prompt.form.querySelector('input')?.focus();
  }
}
