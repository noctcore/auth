'use client';

import type { ActionState } from '@/lib/action-state';
import { ROUTES } from '@/lib/routes';
import { ActionForm, type Csrf } from '../ui/action-form';
import { Field } from '../ui/field';
import { useFragment } from '../ui/use-fragment';

/** The new-password form, carrying the token from the link's fragment. */
export function ResetForm({
  action,
  csrf,
}: {
  readonly action: (previous: ActionState, form: FormData) => Promise<ActionState>;
  readonly csrf: Csrf;
}) {
  const token = useFragment();

  if (token === null) return <p className="loading">Reading the link…</p>;

  if (token === '')
    return (
      <p className="lead">
        This page needs the link from the mail.{' '}
        <a href={ROUTES.forgotPassword}>Ask for a new one</a>.
      </p>
    );

  return (
    <ActionForm
      action={action}
      csrf={csrf}
      label="Set the new password"
      submit="Set the new password"
      busy="Saving…"
      purpose="set the new password"
    >
      <input type="hidden" name="token" value={token} />
      <Field
        name="password"
        label="New password"
        type="password"
        autoComplete="new-password"
        hint="At least 12 characters."
      />
    </ActionForm>
  );
}
