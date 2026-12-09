import type { Metadata } from 'next';
import { csrfField } from '@/lib/csrf';
import { ROUTES } from '@/lib/routes';
import { ActionForm } from '../ui/action-form';
import { Field } from '../ui/field';
import { Screen } from '../ui/screen';
import { requestReset } from './actions';

export const metadata: Metadata = { title: 'Reset your password' };

export default async function ResetPage() {
  return (
    <Screen
      title="Reset your password"
      lead="Enter the address you signed up with, and a link to choose a new password is mailed to it."
      files={['src/app/reset/actions.ts']}
      notes={[
        {
          term: 'The same answer for everyone',
          text: 'An unknown address gets the same sentence as a known one, so this form tells nobody who has an account.',
        },
        {
          term: 'Where the mail goes',
          text: 'In this kit the mail is printed in the server terminal, or written to `MAIL_OUTBOX`.',
        },
      ]}
    >
      <ActionForm
        action={requestReset}
        csrf={await csrfField()}
        label="Send a reset link"
        submit="Send a reset link"
        busy="Sending…"
      >
        <Field name="email" label="Email" type="email" autoComplete="email" />
      </ActionForm>
      <p className="aside-link">
        Remembered it? <a href={ROUTES.signIn}>Sign in</a>
      </p>
    </Screen>
  );
}
