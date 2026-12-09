'use client';

import { useCallback, useState } from 'react';
import type { ActionState } from '@/lib/action-state';
import { ROUTES } from '@/lib/routes';
import { ActionForm, type Csrf } from '../ui/action-form';
import { CheckField, Field } from '../ui/field';
import type { Challenge } from './actions';
import { SecondFactorForm } from './second-factor-form';

interface SignInFlowProps {
  readonly login: (
    previous: ActionState<Challenge>,
    form: FormData,
  ) => Promise<ActionState<Challenge>>;
  readonly secondFactor: (previous: ActionState, form: FormData) => Promise<ActionState>;
  readonly csrf: Csrf;
}

/**
 * The password form, and in its place the code form when sign-in answers a
 * challenge. The challenge stays in this component's state: never in the URL,
 * a log or the browser's history.
 */
export function SignInFlow({ login, secondFactor, csrf }: SignInFlowProps) {
  const [challenge, setChallenge] = useState<string | null>(null);
  const onSuccess = useCallback((value: Challenge | undefined) => {
    if (value !== undefined) setChallenge(value.challenge);
  }, []);

  if (challenge !== null)
    return <SecondFactorForm action={secondFactor} csrf={csrf} challenge={challenge} />;

  return (
    <>
      <ActionForm
        action={login}
        csrf={csrf}
        label="Sign in"
        submit="Sign in"
        busy="Signing in…"
        onSuccess={onSuccess}
      >
        <Field name="email" label="Email" type="email" autoComplete="email" />
        <Field name="password" label="Password" type="password" autoComplete="current-password" />
        <CheckField name="rememberMe" label="Keep me signed in on this device" />
      </ActionForm>
      <p className="aside-link">
        <a href={ROUTES.forgotPassword}>Forgot your password?</a>
      </p>
    </>
  );
}
