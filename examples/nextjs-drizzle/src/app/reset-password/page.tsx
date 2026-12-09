import type { Metadata } from 'next';
import { Screen } from '@/app/ui/screen';
import { csrfField } from '@/lib/csrf';
import { resetPassword } from './actions';
import { ResetForm } from './reset-form';

export const metadata: Metadata = { title: 'Choose a new password' };

// The link carries the token in its fragment (`/reset-password#<token>`),
// which the browser never sends to a server, a proxy or a log. A Client
// Component copies it into the form.
export default async function ResetPasswordPage() {
  return (
    <Screen
      title="Choose a new password"
      files={['src/app/reset-password/reset-form.tsx', 'src/app/reset-password/actions.ts']}
      notes={[
        {
          term: 'Token in the fragment',
          text: 'The token sits after the `#`, so the GET for this page never carries it. The page takes it out of the address bar as soon as it reads it, and sends it only in the POST.',
        },
        {
          term: 'No Referer',
          text: 'Every page sends `Referrer-Policy: same-origin`, so a link you follow to another site carries no Referer at all.',
        },
        {
          term: 'Every session ends',
          text: 'A reset signs the account out everywhere, so whoever knew the old password is out too.',
        },
      ]}
    >
      <ResetForm action={resetPassword} csrf={await csrfField()} />
    </Screen>
  );
}
