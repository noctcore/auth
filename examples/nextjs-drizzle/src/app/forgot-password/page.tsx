import type { Metadata } from 'next';
import Link from 'next/link';
import { ActionForm } from '@/app/ui/action-form';
import { Field } from '@/app/ui/field';
import { Screen } from '@/app/ui/screen';
import { Submit } from '@/app/ui/submit';
import { csrfField } from '@/lib/csrf';
import { MAIL_HINT } from '@/lib/messages';
import { requestReset } from './actions';

export const metadata: Metadata = { title: 'Reset your password' };

export default async function ForgotPasswordPage() {
  return (
    <Screen
      title="Reset your password"
      lead="Enter the address you sign in with. If it has an account, a link to choose a new password goes there."
      files={['src/app/forgot-password/actions.ts']}
      notes={[
        {
          term: 'No account enumeration',
          text: 'The answer is the same whether or not the address has an account, so this form cannot be used to find out who signed up.',
        },
        {
          term: 'One link, once',
          text: 'The link holds a single-use token that expires. Asking again replaces the one sent before.',
        },
      ]}
    >
      <ActionForm
        action={requestReset}
        csrf={await csrfField()}
        label="Send a reset link"
        fieldFor={{ invalid_email: 'email' }}
      >
        <Field name="email" label="Email" type="email" autoComplete="email" maxLength={320} />
        <p className="hint">{MAIL_HINT}</p>
        <div className="form-actions">
          <Submit label="Send a reset link" busy="Sending…" />
        </div>
      </ActionForm>
      <p className="aside-link">
        <Link href="/login" prefetch={false}>
          Back to sign in
        </Link>
      </p>
    </Screen>
  );
}
