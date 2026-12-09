'use client';

import type { ActionState } from '@/lib/action-state';
import { ActionForm, type Csrf } from '../ui/action-form';
import { CheckField, Field } from '../ui/field';

/** The code step of a sign-in: a code from the authenticator app or a recovery code. */
export function SecondFactorForm({
  action,
  csrf,
  challenge,
}: {
  readonly action: (previous: ActionState, form: FormData) => Promise<ActionState>;
  readonly csrf: Csrf;
  readonly challenge: string;
}) {
  return (
    <div className="stack">
      <p className="lead">
        Your password was right. Now enter the 6-digit code your authenticator app shows for this
        account, or one of your recovery codes.
      </p>
      <ActionForm
        action={action}
        csrf={csrf}
        label="Enter your code"
        submit="Continue"
        busy="Checking…"
      >
        <input type="hidden" name="challenge" value={challenge} />
        <Field
          name="code"
          label="Code from your authenticator app, or a recovery code"
          autoComplete="one-time-code"
          maxLength={64}
          autoFocus
        />
        <CheckField name="rememberDevice" label="Remember this device for 30 days" />
      </ActionForm>
    </div>
  );
}
