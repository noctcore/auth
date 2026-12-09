'use client';

import { useId, useState } from 'react';
import { useFieldError, useFieldValue } from './action-form';

interface FieldProps {
  readonly name: string;
  readonly label: string;
  readonly type?: 'email' | 'password' | 'text';
  readonly autoComplete: string;
  readonly hint?: string;
  readonly maxLength?: number;
}

/**
 * A labelled input with its hint and its error tied to it
 * (aria-describedby, aria-invalid). A password gets a Show toggle, so a long
 * passphrase can be checked before it is sent.
 */
export function Field({ name, label, type = 'text', autoComplete, hint, maxLength }: FieldProps) {
  const id = useId();
  const error = useFieldError(name);
  const typed = useFieldValue(name);
  const [shown, setShown] = useState(false);
  const hintId = hint === undefined ? undefined : `${id}-hint`;
  const errorId = `${id}-error`;

  const input = (
    <input
      id={id}
      name={name}
      type={type === 'password' && shown ? 'text' : type}
      autoComplete={autoComplete}
      defaultValue={type === 'password' ? undefined : typed}
      maxLength={maxLength}
      required
      spellCheck={false}
      aria-invalid={error === null ? undefined : true}
      aria-describedby={
        [hintId, error === null ? undefined : errorId].filter(Boolean).join(' ') || undefined
      }
    />
  );

  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {hint === undefined ? null : (
        <p className="hint" id={hintId}>
          {hint}
        </p>
      )}
      {type === 'password' ? (
        <div className="input-reveal">
          {input}
          {/* A toggle: the name stays "Show password", aria-pressed says whether it is on. */}
          <button
            type="button"
            className="reveal"
            aria-pressed={shown}
            aria-controls={id}
            onClick={() => setShown(!shown)}
          >
            Show<span className="visually-hidden"> password</span>
          </button>
        </div>
      ) : (
        input
      )}
      {error === null ? null : (
        <p className="field-error" id={errorId}>
          {error}
        </p>
      )}
    </div>
  );
}

/** A checkbox with its label to the right. */
export function Check({ name, label }: { readonly name: string; readonly label: string }) {
  const id = useId();

  return (
    <div className="field field-check">
      <input id={id} name={name} type="checkbox" />
      <label htmlFor={id}>{label}</label>
    </div>
  );
}
