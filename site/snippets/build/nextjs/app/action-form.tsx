'use client';

import { useActionState, type ReactNode } from 'react';

interface ActionFormProps {
  /** A wrapped Server Action, passed down from a Server Component. */
  action: (previous: unknown, form: FormData) => Promise<unknown>;
  /** From nextAuth.csrfFieldName and await nextAuth.csrfToken(), read on the server. */
  csrf: { readonly name: string; readonly token: string | null };
  children: ReactNode;
}

/** The public code of a refusal or a failed flow, if the action answered one. */
function refusalCode(state: unknown): string | null {
  return typeof state === 'object' && state !== null && 'ok' in state && state.ok === false
    ? String((state as { code?: unknown }).code)
    : null;
}

export function ActionForm({ action, csrf, children }: ActionFormProps) {
  const [state, formAction, pending] = useActionState(action, null);
  const code = refusalCode(state);

  return (
    <form action={formAction}>
      <input type="hidden" name={csrf.name} value={csrf.token ?? ''} />
      <fieldset disabled={pending}>{children}</fieldset>
      {code !== null && <p role="alert">{code}</p>}
    </form>
  );
}
