'use client';

import type { ActionState } from '@/lib/action-state';
import { ROUTES } from '@/lib/routes';
import type { Csrf } from '../../ui/action-form';
import { useFragment } from '../../ui/use-fragment';
import { SecondFactorForm } from '../second-factor-form';

/** The code form for the challenge in the URL fragment, or a way back when there is none. */
export function ChallengeFromFragment({
  action,
  csrf,
}: {
  readonly action: (previous: ActionState, form: FormData) => Promise<ActionState>;
  readonly csrf: Csrf;
}) {
  const challenge = useFragment();

  if (challenge === null) return <p className="loading">Loading…</p>;

  if (challenge === '')
    return (
      <p className="lead">
        This sign-in has no challenge to answer any more. <a href={ROUTES.signIn}>Sign in again</a>.
      </p>
    );

  return <SecondFactorForm action={action} csrf={csrf} challenge={challenge} />;
}
