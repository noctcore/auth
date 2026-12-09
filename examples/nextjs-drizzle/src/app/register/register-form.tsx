'use client';

import Link from 'next/link';
import { ActionForm, type ActionState } from '@/app/ui/action-form';
import { Field } from '@/app/ui/field';
import { Submit } from '@/app/ui/submit';
import { MAIL_HINT } from '@/lib/messages';

interface RegisterFormProps {
  readonly action: (previous: ActionState, form: FormData) => Promise<ActionState>;
  readonly csrf: { readonly name: string; readonly token: string | null };
}

/** The sign-up form, and what replaces it once the action answered. */
export function RegisterForm({ action, csrf }: RegisterFormProps) {
  return (
    <ActionForm
      action={action}
      csrf={csrf}
      label="Create an account"
      fieldFor={{
        invalid_email: 'email',
        email_not_ascii: 'email',
        email_domain_not_allowed: 'email',
        weak_password: 'password',
        password_too_long: 'password',
        breached_password: 'password',
      }}
      done={() => (
        <>
          <p>
            Check your inbox. If the address was free, the account is ready and a link to confirm it
            is on its way.
          </p>
          <p className="hint">{MAIL_HINT}</p>
          <Link className="button" href="/login" prefetch={false}>
            Sign in
          </Link>
        </>
      )}
    >
      <Field name="email" label="Email" type="email" autoComplete="email" maxLength={320} />
      <Field
        name="password"
        label="Password"
        type="password"
        autoComplete="new-password"
        hint="At least 12 characters. A few unrelated words make a strong one."
      />
      <div className="form-actions">
        <Submit label="Create account" busy="Creating…" />
      </div>
    </ActionForm>
  );
}
