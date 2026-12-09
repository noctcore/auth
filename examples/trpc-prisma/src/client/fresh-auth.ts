// The answers to `fresh_auth_required` and `second_factor_required`: ask for
// the password (or an authenticator code) right where the action was, prove
// it, then run the action again. No modal, no page change, and a Cancel that
// puts things back as they were.
import { h, replace, uid } from './dom';
import { createForm, password, type FormHandle } from './form';
import { api, authCode } from './trpc';

const SIX_DIGITS = /^\d{6}$/u;
const WHITESPACE = /\s/gu;

/** Six digits (whitespace ignored) are a TOTP code; anything else is a recovery code. */
export function secondFactorMethod(code: string): 'totp' | 'recovery-code' {
  return SIX_DIGITS.test(code.replace(WHITESPACE, '')) ? 'totp' : 'recovery-code';
}

interface Prompt {
  readonly title: (purpose: string) => string;
  readonly hint: string;
  readonly build: (retry: () => Promise<void>) => FormHandle;
}

/** The password, through `reauthenticate`, which rotates the session and its CSRF token. */
const passwordPrompt: Prompt = {
  title: (purpose) => `Enter your password to ${purpose}`,
  hint: 'This change needs a password entered in the last few minutes.',
  build: (retry) =>
    createForm({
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
        await retry();
      },
    }),
};

/** A code from the authenticator app, or a recovery code, through `twoFactorStepUp`. */
const codePrompt: Prompt = {
  title: (purpose) => `Enter a code to ${purpose}`,
  hint: 'This change needs your second factor too, not only the password, so a stolen password cannot make it.',
  build: (retry) =>
    createForm({
      name: 'Confirm with a code',
      fields: [
        {
          name: 'code',
          label: 'Code from your authenticator app, or a recovery code',
          autocomplete: 'one-time-code',
          maxlength: 64,
        },
      ],
      submit: 'Confirm and continue',
      busy: 'Checking…',
      fieldFor: { invalid_second_factor: 'code' },
      onSubmit: async (form) => {
        const code = form.value('code');

        await api.twoFactorStepUp.mutate({
          method: secondFactorMethod(code),
          code,
        });

        await retry();
      },
    }),
};

const PROMPTS: Readonly<Record<string, Prompt>> = {
  fresh_auth_required: passwordPrompt,
  second_factor_required: codePrompt,
};

/**
 * While a prompt is open, the other controls of its block are inert, so a
 * click elsewhere cannot swap the prompt for a different action.
 */
function holdSiblings(slot: HTMLElement, held: boolean): void {
  const blocks = slot.parentElement?.querySelectorAll<HTMLElement>(
    ':scope > .row, :scope > .sessions, :scope > .form',
  );

  for (const element of blocks ?? []) element.inert = held;
}

/**
 * Runs `action`. When the server asks for a fresh password or a second-factor
 * proof first, shows the prompt in `slot`, titled with `purpose` ("turn off
 * two-step sign-in"), and runs the action again once it is given (which may
 * ask for the other proof next). The returned promise settles when the
 * action is done or a prompt is shown.
 */
export async function withProof(
  slot: HTMLElement,
  purpose: string,
  action: () => Promise<void>,
): Promise<void> {
  // Where focus goes back to on Cancel: the control that started the action.
  const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;

  const close = (): void => {
    replace(slot);
    holdSiblings(slot, false);
  };

  const attempt = async (): Promise<void> => {
    try {
      await action();
      close();
    } catch (error) {
      const prompt = PROMPTS[authCode(error) ?? ''];

      if (prompt === undefined) throw error;

      const form = prompt.build(attempt);
      const cancel = h('button', { type: 'button', class: 'button secondary' }, 'Cancel');

      cancel.addEventListener('click', () => {
        close();
        opener?.focus();
      });

      form.form.querySelector('.form-actions')?.append(cancel);

      // A named group, so moving into the field announces what the proof is for.
      const titleId = uid('reauth-title');
      const hintId = uid('reauth-hint');

      replace(
        slot,
        h(
          'div',
          {
            class: 'reauth',
            role: 'group',
            'aria-labelledby': titleId,
            'aria-describedby': hintId,
          },
          h('p', { class: 'reauth-title', id: titleId }, prompt.title(purpose)),
          h('p', { class: 'hint', id: hintId }, prompt.hint),
          form.form,
        ),
      );

      holdSiblings(slot, true);
      form.form.querySelector('input')?.focus();
    }
  };

  await attempt();
}
