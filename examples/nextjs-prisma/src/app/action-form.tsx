'use client';

import { useActionState, type ReactNode } from 'react';

/** What the example's actions answer, or a refusal from the adapter. */
export type ActionState =
  | { readonly ok: true; readonly message?: string }
  | { readonly ok: false; readonly code: string }
  | null;

interface ActionFormProps {
  /** A wrapped Server Action, passed down from a Server Component. */
  readonly action: (previous: ActionState, form: FormData) => Promise<ActionState>;
  /** From `csrfField()`, read on the server. */
  readonly csrf: { readonly name: string; readonly token: string | null };
  readonly label: string;
  readonly children?: ReactNode;
}

export function ActionForm({ action, csrf, label, children }: ActionFormProps) {
  const [state, formAction, pending] = useActionState(action, null);

  return (
    <form action={formAction} aria-label={label}>
      <input type="hidden" name={csrf.name} value={csrf.token ?? ''} />
      <fieldset disabled={pending}>{children}</fieldset>
      {state?.ok === false && <p role="alert">{state.code}</p>}
      {state?.ok === true && state.message !== undefined && <p role="status">{state.message}</p>}
    </form>
  );
}
