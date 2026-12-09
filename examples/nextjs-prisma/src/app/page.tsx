import { nextAuth } from '@/lib/auth';
import { ROUTES } from '@/lib/routes';
import { Screen } from './ui/screen';

export default async function Home() {
  const signedIn = await nextAuth.getSession();

  return (
    <Screen
      title="noctcore auth on Next.js"
      lead="An App Router app on @noctcore/auth-nextjs, Prisma and Redis: sign-in, email verification, two-step sign-in, GitHub and API keys."
      files={['src/lib/auth.ts', 'src/proxy.ts', 'src/app/page.tsx']}
      notes={[
        {
          term: 'Read on the server',
          text: 'This page asks `nextAuth.getSession()` while it renders: the session is checked against the store on every request, and only the fields shown here reach the browser.',
        },
        {
          term: 'A hint, not a check',
          text: 'The proxy (`src/proxy.ts`) sends a browser without a session cookie to sign in before a protected page renders, and hands out the CSRF token. The pages and actions still check the session themselves.',
        },
      ]}
    >
      {signedIn ? (
        <>
          <p className="email-line">
            <span data-testid="email">Signed in as {signedIn.user.email}</span>
          </p>
          <p>
            <a className="button" href={ROUTES.account}>
              Open your account
            </a>
          </p>
        </>
      ) : (
        <>
          <p>Signed out</p>
          <div className="row">
            <a className="button" href={ROUTES.signIn}>
              Sign in
            </a>
            <a className="button secondary" href={ROUTES.register}>
              Create an account
            </a>
          </div>
        </>
      )}
    </Screen>
  );
}
