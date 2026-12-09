import type { Metadata } from 'next';
import { csrfField } from '@/lib/csrf';
import { Screen } from '../../ui/screen';
import { secondFactor } from '../actions';
import { ChallengeFromFragment } from './challenge-from-fragment';

export const metadata: Metadata = { title: 'Enter your code' };

// Where the GitHub callback sends a user with two-step sign-in. The
// challenge rides in the fragment (`#<challenge>`), which the browser never
// sends to a server, a log or a Referer header.
export default async function SecondFactorPage() {
  return (
    <Screen
      title="Enter your code"
      files={['src/app/auth/github/callback/route.ts', 'src/app/login/actions.ts']}
      notes={[
        {
          term: 'A second factor after GitHub too',
          text: 'GitHub vouches for who you are at GitHub, not for your second factor: the callback answers a challenge, and the session is issued only after the code.',
        },
        {
          term: 'In the fragment',
          text: 'The callback puts the challenge after `#`, and this page takes it out of the address bar as soon as it reads it.',
        },
      ]}
    >
      <ChallengeFromFragment action={secondFactor} csrf={await csrfField()} />
    </Screen>
  );
}
