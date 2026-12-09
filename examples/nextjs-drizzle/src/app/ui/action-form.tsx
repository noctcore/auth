'use client';

import {
  createContext,
  useActionState,
  useContext,
  useId,
  useState,
  type FormEvent,
  type ReactNode,
} from 'react';
import { messageFor } from '@/lib/messages';

/** What the kit's actions answer, or a refusal from the adapter. */
export type ActionState =
  | { readonly ok: true; readonly message?: string }
  | { readonly ok: false; readonly code: string }
  | null;

/** The field a refusal is about, so the field shows it: `{ weak_password: 'password' }`. */
export type FieldFor = Readonly<Record<string, string>>;

interface FormContext {
  /** The refusal's sentence when it names this field, else null. */
  errorFor(field: string): string | null;
  /** What was typed in this field at the last submit (never a password). */
  valueFor(field: string): string | undefined;
}

const Context = createContext<FormContext>({ errorFor: () => null, valueFor: () => undefined });

/** Read by `Field`: the error to show under it, if the last answer named it. */
export const useFieldError = (field: string): string | null => useContext(Context).errorFor(field);

/** Read by `Field`: the value to put back after React resets the form. */
export const useFieldValue = (field: string): string | undefined =>
  useContext(Context).valueFor(field);

/**
 * The text and email fields of a form being submitted. React resets a form
 * once its action answers, so a refused sign-in would empty the address too;
 * these come back as the fields' default values. Passwords are left out on
 * purpose: they are typed again.
 */
function typedValues(form: HTMLFormElement): Record<string, string> {
  const values: Record<string, string> = {};

  for (const element of Array.from(form.elements)) {
    if (
      element instanceof HTMLInputElement &&
      (element.type === 'email' || element.type === 'text') &&
      element.name !== ''
    )
      values[element.name] = element.value;
  }

  return values;
}

interface ActionFormProps {
  /** A wrapped Server Action, passed down from a Server Component. */
  readonly action: (previous: ActionState, form: FormData) => Promise<ActionState>;
  /** From `csrfField()`, read on the server. */
  readonly csrf: { readonly name: string; readonly token: string | null };
  /** The form's accessible name, which tests and screen readers find it by. */
  readonly label: string;
  readonly fieldFor?: FieldFor;
  readonly className?: string;
  readonly children: ReactNode;
  /** Shown in place of the form once the action answered ok. */
  readonly done?: (message: string | undefined) => ReactNode;
}

/**
 * A form posting to a Server Action, with the CSRF field, a live region for
 * the action's answer and the refusal's sentence on the field it names
 * (aria-invalid, aria-describedby). It works before JavaScript loads too: the
 * form posts and the page renders the answer.
 */
export function ActionForm({
  action,
  csrf,
  label,
  fieldFor = {},
  className = 'form',
  children,
  done,
}: ActionFormProps) {
  const [state, formAction] = useActionState(action, null);
  const [values, setValues] = useState<Record<string, string>>({});
  const id = useId();
  const refusal = state?.ok === false ? state.code : null;
  const field = refusal === null ? undefined : fieldFor[refusal];

  if (state?.ok === true && done !== undefined) {
    return (
      <div className="done" role="status">
        {done(state.message)}
      </div>
    );
  }

  const context: FormContext = {
    errorFor: (name) => (refusal !== null && field === name ? messageFor(refusal) : null),
    valueFor: (name) => values[name],
  };
  const remember = (event: FormEvent<HTMLFormElement>) =>
    setValues(typedValues(event.currentTarget));

  return (
    <Context value={context}>
      <form
        action={formAction}
        onSubmit={remember}
        aria-label={label}
        className={className}
        id={id}
        noValidate
      >
        <input type="hidden" name={csrf.name} value={csrf.token ?? ''} />
        {children}
        {/* Both regions exist before anything is announced, so screen readers pick up the change. */}
        <div className="form-error" role="alert">
          {refusal !== null && field === undefined ? messageFor(refusal) : null}
        </div>
        <p className="form-status" role="status">
          {state?.ok === true ? (state.message ?? null) : null}
        </p>
      </form>
    </Context>
  );
}
