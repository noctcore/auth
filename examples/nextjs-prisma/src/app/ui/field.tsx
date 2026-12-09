'use client';

import { useId, useState, type InputHTMLAttributes } from 'react';

interface FieldProps extends Omit<
  InputHTMLAttributes<HTMLInputElement>,
  'id' | 'name' | 'aria-describedby'
> {
  readonly name: string;
  readonly label: string;
  readonly hint?: string;
}

/** A labelled input with its hint tied to it (aria-describedby); a password one gets a Show button. */
export function Field({ name, label, hint, type = 'text', required = true, ...rest }: FieldProps) {
  const id = useId();
  const hintId = hint === undefined ? undefined : `${id}-hint`;
  const [shown, setShown] = useState(false);

  const input = (
    <input
      {...rest}
      id={id}
      name={name}
      type={type === 'password' && shown ? 'text' : type}
      required={required}
      spellCheck={false}
      aria-describedby={hintId}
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
            onClick={() => setShown((value) => !value)}
          >
            Show<span className="visually-hidden"> password</span>
          </button>
        </div>
      ) : (
        input
      )}
    </div>
  );
}

/** A checkbox with its label beside it. */
export function CheckField({
  name,
  label,
  value,
  defaultChecked,
}: {
  readonly name: string;
  readonly label: string;
  readonly value?: string;
  readonly defaultChecked?: boolean;
}) {
  const id = useId();

  return (
    <div className="field field-check">
      <input
        id={id}
        name={name}
        type="checkbox"
        {...(value === undefined ? {} : { value })}
        {...(defaultChecked === undefined ? {} : { defaultChecked })}
      />
      <label htmlFor={id}>{label}</label>
    </div>
  );
}
