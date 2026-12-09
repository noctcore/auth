'use client';

import {
  startTransition,
  useActionState,
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from 'react';
import type { ActionState } from '@/lib/action-state';
import { messageFor } from '@/lib/messages';
import { ProofPrompt } from './proof-prompt';

export interface Csrf {
  readonly name: string;
  readonly token: string | null;
}

interface ActionFormProps<T> {
  /** A wrapped Server Action, passed down from a Server Component. */
  readonly action: (previous: ActionState<T>, form: FormData) => Promise<ActionState<T>>;
  /** From `csrfField()`, read on the server. */
  readonly csrf: Csrf;
  /** The form's accessible name, which tests and screen readers find it by. */
  readonly label: string;
  readonly submit: string;
  readonly busy?: string;
  readonly tone?: 'primary' | 'secondary' | 'danger';
  /** What a proof prompt says the proof is for: "turn off two-step sign-in". */
  readonly purpose?: string;
  /** Clears the fields after a success (a password change, a sent code). */
  readonly resetOnSuccess?: boolean;
  /** Called once per success with the action's value: a block keeps it in its own state. */
  readonly onSuccess?: (value: T | undefined) => void;
  readonly className?: string;
  readonly children?: ReactNode;
  /** Buttons beside the submit button. */
  readonly actions?: ReactNode;
}

const BUTTON = {
  primary: 'button',
  secondary: 'button secondary',
  danger: 'button secondary danger',
} as const;

/** Codes that only open a prompt: the prompt says what is needed, no error line. */
const PROMPT_ONLY = new Set(['fresh_auth_required', 'second_factor_required']);

/**
 * A form posting to a wrapped Server Action: the CSRF field, the fields
 * disabled while it runs (a double click sends one request), the answer in
 * a polite or an assertive region, and the proof prompt when the action
 * asks for a password or a code first. Submitted from JavaScript so React
 * does not clear the fields when a prompt opens; without JavaScript the
 * form still posts to the action.
 */
export function ActionForm<T = undefined>({
  action,
  csrf,
  label,
  submit,
  busy = 'Working…',
  tone = 'primary',
  purpose = 'continue',
  resetOnSuccess = false,
  onSuccess,
  className = 'form',
  children,
  actions,
}: ActionFormProps<T>) {
  const [state, dispatch, pending] = useActionState(action, null);
  const [dismissed, setDismissed] = useState<ActionState<T>>(null);
  const form = useRef<HTMLFormElement>(null);
  const reported = useRef<ActionState<T>>(null);

  useEffect(() => {
    if (state === null || state === reported.current || !state.ok) return;

    reported.current = state;

    if (resetOnSuccess) form.current?.reset();

    onSuccess?.(state.value);
  }, [state, resetOnSuccess, onSuccess]);

  const needs = state !== null && !state.ok && state !== dismissed ? state.needs : undefined;
  const error = state !== null && !state.ok && !PROMPT_ONLY.has(state.code) ? state.code : null;
  const message = state?.ok === true ? state.message : undefined;

  const send = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();

    const data = new FormData(event.currentTarget);

    startTransition(() => dispatch(data));
  };

  return (
    <form
      ref={form}
      action={dispatch}
      onSubmit={send}
      aria-label={label}
      className={className}
      aria-busy={pending}
    >
      <input type="hidden" name={csrf.name} value={csrf.token ?? ''} />
      {children === undefined ? null : (
        <fieldset className="fields" disabled={pending} inert={needs !== undefined}>
          {children}
        </fieldset>
      )}
      {needs === undefined ? null : (
        <ProofPrompt
          kind={needs}
          purpose={purpose}
          disabled={pending}
          onCancel={() => setDismissed(state)}
        />
      )}
      <div className="form-actions">
        <button type="submit" className={BUTTON[tone]} disabled={pending}>
          {pending ? busy : needs === undefined ? submit : 'Confirm and continue'}
        </button>
        {needs === undefined ? actions : null}
      </div>
      {/* Both regions are in the page before anything is said, so screen readers announce the change. */}
      <p className="form-error" role="alert">
        {error === null ? '' : messageFor(error)}
      </p>
      <p className="form-status" role="status">
        {message ?? ''}
      </p>
    </form>
  );
}
