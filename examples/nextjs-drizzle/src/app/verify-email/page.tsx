import type { Metadata } from 'next';
import { Screen } from '@/app/ui/screen';
import { csrfField } from '@/lib/csrf';
import { verifyEmail } from './actions';
import { VerifyForm } from './verify-form';

export const metadata: Metadata = { title: 'Confirm your email address' };

export default async function VerifyEmailPage() {
  return (
    <Screen
      title="Confirm your email address"
      files={['src/app/verify-email/verify-form.tsx', 'src/app/verify-email/actions.ts']}
      notes={[
        {
          term: 'Nothing happens on load',
          text: 'Mail scanners and link previews open links before people do. Loading this page verifies nothing: the address is confirmed only by the POST the button sends.',
        },
        {
          term: 'Token from the fragment',
          text: 'The token sits after the `#`, so the GET a scanner sends never carries it. The page takes it out of the address bar as soon as it reads it.',
        },
        {
          term: 'Works on another device',
          text: 'Opened where you are signed in as this account, the session is renewed. Opened anywhere else, the address is confirmed, every session of the account ends and nobody is signed in (`linkWithoutSession`).',
        },
      ]}
    >
      <VerifyForm action={verifyEmail} csrf={await csrfField()} />
    </Screen>
  );
}
