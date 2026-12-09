'use client';

import { useFormStatus } from 'react-dom';

interface SubmitProps {
  readonly label: string;
  /** Shown while the action runs; the button is disabled, so a double click sends one request. */
  readonly busy: string;
  readonly tone?: 'primary' | 'secondary' | 'danger';
}

const CLASSES = {
  primary: 'button',
  secondary: 'button secondary',
  danger: 'button secondary danger',
} as const;

export function Submit({ label, busy, tone = 'primary' }: SubmitProps) {
  const { pending } = useFormStatus();

  return (
    <button
      type="submit"
      className={CLASSES[tone]}
      disabled={pending}
      aria-busy={pending || undefined}
      // The accessible name stays the label, so a test or a screen reader finds it while it runs.
      aria-label={label}
    >
      {pending ? busy : label}
    </button>
  );
}
