import type { Metadata } from 'next';
import { csrfField } from '@/lib/csrf';
import { Screen } from '../ui/screen';
import { verifyEmailLink } from './actions';
import { ConfirmLink } from './confirm-link';

export const metadata: Metadata = { title: 'Confirm your address' };

// The page a verification mail links to (EMAIL_VERIFICATION=link), with the
// token in the fragment. Nothing is verified until the button is pressed.
export default async function VerifyEmailPage() {
  return (
    <Screen
      title="Confirm your address"
      files={['src/app/verify-email/actions.ts', 'src/app/verify-email/confirm-link.tsx']}
      notes={[
        {
          term: 'A click, not a visit',
          text: 'Opening the link verifies nothing: the Confirm button posts the token to a Server Action. A mail scanner that fetches every link in a mail confirms no address.',
        },
        {
          term: 'Any device',
          text: 'The link works signed in, signed out or on another device (`linkWithoutSession`). Signed in as this account, the session is renewed; signed in as another, it is refused.',
        },
      ]}
    >
      <ConfirmLink action={verifyEmailLink} csrf={await csrfField()} />
    </Screen>
  );
}
