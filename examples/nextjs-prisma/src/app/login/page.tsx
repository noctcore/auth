import type { Metadata } from 'next';
import { config } from '@/lib/auth';
import { csrfField } from '@/lib/csrf';
import { messageFor } from '@/lib/messages';
import { ROUTES } from '@/lib/routes';
import { Screen } from '../ui/screen';
import { login, secondFactor } from './actions';
import { SignInFlow } from './sign-in-flow';

export const metadata: Metadata = { title: 'Sign in' };

/** Why a GitHub flow came back here: only a known code, shown as a fixed sentence. */
function noticeFrom(error: string | string[] | undefined) {
  return typeof error === 'string' ? { text: messageFor(error), tone: 'stop' as const } : null;
}

export default async function LoginPage({
  searchParams,
}: {
  readonly searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { error } = await searchParams;

  return (
    <Screen
      title="Sign in"
      notice={noticeFrom(error)}
      files={['src/app/login/actions.ts', 'src/lib/two-factor.ts', 'src/app/auth/github']}
      notes={[
        {
          term: 'Login CSRF',
          text: 'Even this form posts to a wrapped Server Action (`nextAuth.action` with `session: optional`), so a page on another site cannot sign you in to its own account.',
        },
        {
          term: 'One answer',
          text: 'An unknown address and a wrong password get the same sentence, after the same work: the form does not tell anyone who has an account.',
        },
        {
          term: 'Two-step sign-in',
          text: 'A user with a second factor gets a challenge instead of a session, and the code form replaces this one. A device remembered at that step skips it for 30 days: the adapter writes its cookie with the session.',
        },
        {
          term: 'GitHub',
          text: 'Sign-in with GitHub is a Route Handler pair: one sends the browser to GitHub with a state cookie, the callback checks it and signs in. Off until a GitHub OAuth app is configured.',
        },
      ]}
    >
      <SignInFlow login={login} secondFactor={secondFactor} csrf={await csrfField()} />
      {config.github === null ? null : (
        <div className="alt-sign-in">
          <p className="divider">
            <span>or</span>
          </p>
          <a className="button secondary" href={ROUTES.githubSignIn}>
            Sign in with GitHub
          </a>
        </div>
      )}
      <p className="aside-link">
        New here? <a href={ROUTES.register}>Create an account</a>
      </p>
    </Screen>
  );
}
