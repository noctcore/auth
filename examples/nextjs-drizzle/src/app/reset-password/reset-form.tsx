'use client';

import Link from 'next/link';
import { ActionForm, type ActionState } from '@/app/ui/action-form';
import { Field } from '@/app/ui/field';
import { useFragmentToken } from '@/app/ui/fragment-token';
import { Submit } from '@/app/ui/submit';

interface ResetFormProps {
  readonly action: (previous: ActionState, form: FormData) => Promise<ActionState>;
  readonly csrf: { readonly name: string; readonly token: string | null };
}

export function ResetForm({ action, csrf }: ResetFormProps) {
  const token = useFragmentToken();

  // Not read yet: the page is still hydrating.
  if (token === undefined) return <p className="lead">Reading the link…</p>;

  if (token === null) {
    return (
      <>
        <p className="lead">
          This link is incomplete. Open the link from the mail again, or ask for a new one.
        </p>
        <p className="aside-link">
          <Link href="/forgot-password" prefetch={false}>
            Ask for a new link
          </Link>
        </p>
      </>
    );
  }

  return (
    <ActionForm
      action={action}
      csrf={csrf}
      label="Set the new password"
      fieldFor={{
        weak_password: 'password',
        password_too_long: 'password',
        breached_password: 'password',
      }}
    >
      <input type="hidden" name="token" value={token} />
      <Field
        name="password"
        label="New password"
        type="password"
        autoComplete="new-password"
        hint="At least 12 characters."
      />
      <div className="form-actions">
        <Submit label="Set the new password" busy="Saving…" />
      </div>
    </ActionForm>
  );
}
