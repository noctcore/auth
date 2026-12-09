import type { Metadata } from 'next';
import { csrfField } from '@/lib/csrf';
import { ROUTES } from '@/lib/routes';
import { ActionForm } from '../ui/action-form';
import { Field } from '../ui/field';
import { Screen } from '../ui/screen';
import { register } from './actions';

export const metadata: Metadata = { title: 'Create an account' };

export default async function RegisterPage() {
  return (
    <Screen
      title="Create an account"
      lead="An email address and a password of 12 characters or more."
      files={['src/app/register/actions.ts', 'src/lib/auth.ts']}
      notes={[
        {
          term: 'No account enumeration',
          text: 'A free address and a taken one get the same answer, so this form cannot be used to find out who has an account.',
        },
        {
          term: 'Argon2id',
          text: 'The password is hashed with `argon2id()` before it is stored: a leaked table cannot be read back as passwords.',
        },
        {
          term: 'Every export is an endpoint',
          text: 'Each export of a `use server` file is a public POST endpoint, so each one is wrapped: the Origin, fetch metadata and CSRF token checks run first.',
        },
      ]}
    >
      <ActionForm
        action={register}
        csrf={await csrfField()}
        label="Register"
        submit="Create account"
        busy="Creating…"
        resetOnSuccess
      >
        <Field name="email" label="Email" type="email" autoComplete="email" />
        <Field
          name="password"
          label="Password"
          type="password"
          autoComplete="new-password"
          hint="At least 12 characters."
        />
      </ActionForm>
      <p className="aside-link">
        Have an account? <a href={ROUTES.signIn}>Sign in</a>
      </p>
    </Screen>
  );
}
