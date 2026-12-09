import { oauthFlows } from '@noctcore/auth/oauth';
import type { Metadata } from 'next';
import Link from 'next/link';
import { redirect } from 'next/navigation';
import { ActionForm } from '@/app/ui/action-form';
import { Check, Field } from '@/app/ui/field';
import { readNotice, type SearchParams } from '@/app/ui/notice';
import { Screen } from '@/app/ui/screen';
import { Submit } from '@/app/ui/submit';
import { auth, nextAuth } from '@/lib/auth';
import { csrfField } from '@/lib/csrf';
import { login } from './actions';

export const metadata: Metadata = { title: 'Sign in' };

export default async function LoginPage({ searchParams }: { readonly searchParams: SearchParams }) {
  if (await nextAuth.getSession()) redirect('/account');

  const github = oauthFlows(auth) !== null;

  return (
    <Screen
      title="Sign in"
      notice={await readNotice(searchParams)}
      files={['src/app/login/actions.ts', 'src/app/auth/oauth/[provider]/route.ts']}
      notes={[
        {
          term: 'Login CSRF',
          text: 'Even sign-in runs through `nextAuth.action`, so a form on another site cannot sign this browser in to an account of its choosing. The session cookie is `HttpOnly`: this page never sees it.',
        },
        {
          term: 'No account enumeration',
          text: 'An unknown address and a wrong password get the same code, `invalid_credentials`, and the same sentence.',
        },
        {
          term: 'GitHub by its user id',
          text: 'A GitHub sign-in finds the account by GitHub’s numeric user id, never the address, and signs up only an address GitHub says is verified.',
        },
      ]}
    >
      <ActionForm
        action={login}
        csrf={await csrfField()}
        label="Sign in"
        fieldFor={{ invalid_email: 'email' }}
      >
        <Field name="email" label="Email" type="email" autoComplete="username" maxLength={320} />
        <Field name="password" label="Password" type="password" autoComplete="current-password" />
        <Check name="rememberMe" label="Keep me signed in on this device" />
        <div className="form-actions">
          <Submit label="Sign in" busy="Signing in…" />
        </div>
      </ActionForm>
      {github ? (
        <div className="alt-sign-in">
          <p className="alt-label">Or</p>
          {/* A plain link: the Route Handler sends the browser on to GitHub. */}
          <a className="button secondary" href="/auth/oauth/github">
            Continue with GitHub
          </a>
        </div>
      ) : null}
      <p className="aside-link">
        <Link href="/forgot-password" prefetch={false}>
          Forgot your password?
        </Link>
      </p>
      <p className="aside-link">
        New here?{' '}
        <Link href="/register" prefetch={false}>
          Create an account
        </Link>
      </p>
    </Screen>
  );
}
