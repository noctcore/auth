import type { Metadata } from 'next';
import { csrfField } from '@/lib/csrf';
import { resetPassword } from '../reset/actions';
import { Screen } from '../ui/screen';
import { ResetForm } from './reset-form';

export const metadata: Metadata = { title: 'Choose a new password' };

// The link carries the token in its fragment (`/reset-password#<token>`),
// which the browser never sends to a server, a proxy or a log. A Client
// Component copies it into the form.
export default async function ResetPasswordPage() {
  return (
    <Screen
      title="Choose a new password"
      files={['src/app/reset/actions.ts', 'src/app/reset-password/reset-form.tsx']}
      notes={[
        {
          term: 'The token in the fragment',
          text: 'The link puts its token after `#`: the browser sends it to no server, log or Referer header, and this page takes it out of the address bar once read.',
        },
        {
          term: 'Signed out everywhere',
          text: 'Setting the new password ends every session of the account, this browser included, and you sign in again.',
        },
        {
          term: 'Two-step sign-in still counts',
          text: 'For an account with a second factor the reset asks for a code too (`second_factor_required`), so a mailbox alone does not take the account over.',
        },
      ]}
    >
      <ResetForm action={resetPassword} csrf={await csrfField()} />
    </Screen>
  );
}
