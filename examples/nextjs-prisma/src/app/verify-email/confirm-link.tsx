'use client';

import type { ActionState } from '@/lib/action-state';
import { ROUTES } from '@/lib/routes';
import { ActionForm, type Csrf } from '../ui/action-form';
import { useFragment } from '../ui/use-fragment';

/** The Confirm button, carrying the token from the link's fragment. */
export function ConfirmLink({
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
        This page needs the link from the mail. Ask for a new one from{' '}
        <a href={ROUTES.account}>your account</a>.
      </p>
    );

  return (
    <>
      <p className="lead">Press the button to confirm that this mailbox is yours.</p>
      <ActionForm
        action={action}
        csrf={csrf}
        label="Confirm your address"
        submit="Confirm address"
        busy="Confirming…"
      >
        <input type="hidden" name="token" value={token} />
      </ActionForm>
      <p className="aside-link">
        <a href={ROUTES.account}>Go to your account</a>
      </p>
    </>
  );
}
