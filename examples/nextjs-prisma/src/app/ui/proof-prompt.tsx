'use client';

import { useEffect, useId, useRef } from 'react';
import { PROOF_FIELDS, type Proof } from '@/lib/action-state';
import { Field } from './field';

const PROMPTS = {
  password: {
    title: (purpose: string) => `Enter your password to ${purpose}`,
    hint: 'This change needs a password entered in the last few minutes.',
    label: 'Current password',
  },
  code: {
    title: (purpose: string) => `Enter a code to ${purpose}`,
    hint: 'This change needs your second factor too, so a stolen password alone cannot make it.',
    label: 'Code from your authenticator app, or a recovery code',
  },
} as const;

/**
 * The answer to `fresh_auth_required` and `second_factor_required`, right
 * where the action was: no modal, no page change. Its field goes out with
 * the form, and the action proves it before running again (src/lib/proof.ts).
 */
export function ProofPrompt({
  kind,
  purpose,
  disabled,
  onCancel,
}: {
  readonly kind: Proof;
  readonly purpose: string;
  readonly disabled: boolean;
  readonly onCancel: () => void;
}) {
  const prompt = PROMPTS[kind];
  const titleId = useId();
  const hintId = useId();
  const group = useRef<HTMLDivElement>(null);

  // Focus moves into the prompt, which names what the proof is for.
  useEffect(() => {
    group.current?.querySelector('input')?.focus();
  }, [kind]);

  return (
    <div
      ref={group}
      className="reauth"
      role="group"
      aria-labelledby={titleId}
      aria-describedby={hintId}
    >
      <p className="reauth-title" id={titleId}>
        {prompt.title(purpose)}
      </p>
      <p className="hint" id={hintId}>
        {prompt.hint}
      </p>
      <fieldset className="fields" disabled={disabled}>
        {kind === 'password' ? (
          <Field
            name={PROOF_FIELDS.password}
            label={prompt.label}
            type="password"
            autoComplete="current-password"
          />
        ) : (
          <Field
            name={PROOF_FIELDS.code}
            label={prompt.label}
            autoComplete="one-time-code"
            maxLength={64}
          />
        )}
      </fieldset>
      <div>
        <button type="button" className="link-button" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </div>
  );
}
