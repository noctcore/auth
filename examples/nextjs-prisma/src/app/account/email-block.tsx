'use client';

import { useCallback, useState, type ReactNode } from 'react';
import type { ActionState } from '@/lib/action-state';
import { ActionForm, type Csrf } from '../ui/action-form';
import { Badge, Block } from '../ui/block';
import { Field } from '../ui/field';

type Action = (previous: ActionState, form: FormData) => Promise<ActionState>;

interface EmailBlockProps {
  /** "Signed in as ...", rendered on the server so it is in the RSC payload as text. */
  readonly identity: ReactNode;
  readonly verified: boolean;
  readonly mode: 'code' | 'link';
  readonly csrf: Csrf;
  readonly requestVerification: Action;
  readonly verifyCode: Action;
}

/** The address, whether it is confirmed, and the way to confirm it. */
export function EmailBlock({
  identity,
  verified,
  mode,
  csrf,
  requestVerification,
  verifyCode,
}: EmailBlockProps) {
  // The code form shows once a code was sent, and stays across re-renders.
  const [sent, setSent] = useState(false);
  const onSent = useCallback(() => setSent(true), []);

  return (
    <Block
      title="Email address"
      description="Confirming the address proves the mailbox is yours."
      status={<Badge ok={verified}>{verified ? 'Confirmed' : 'Not confirmed'}</Badge>}
    >
      <p className="email-line">{identity}</p>
      {verified ? null : (
        <>
          <ActionForm
            action={requestVerification}
            csrf={csrf}
            label={mode === 'code' ? 'Send a code' : 'Send a confirmation link'}
            submit={mode === 'code' ? 'Send a code' : 'Send a confirmation link'}
            busy="Sending…"
            tone="secondary"
            onSuccess={onSent}
          />
          {sent ? (
            <p className="hint">
              In this kit the mail is printed in the server terminal (or written to MAIL_OUTBOX).
            </p>
          ) : null}
          {mode === 'code' && sent ? (
            <ActionForm
              action={verifyCode}
              csrf={csrf}
              label="Confirm with the code"
              submit="Confirm address"
              busy="Checking…"
            >
              <Field
                name="code"
                label="Code from the mail"
                autoComplete="one-time-code"
                inputMode="numeric"
                maxLength={64}
                autoFocus
              />
            </ActionForm>
          ) : null}
        </>
      )}
    </Block>
  );
}
