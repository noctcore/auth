'use client';

import { useRouter } from 'next/navigation';
import { useCallback, useState } from 'react';
import type { ActionState } from '@/lib/action-state';
import { ActionForm, type Csrf } from '../../ui/action-form';
import { Badge, Block } from '../../ui/block';
import { CopyButton } from '../../ui/copy-button';
import { Field } from '../../ui/field';
import { QrCode } from '../../ui/qr-code';
import { focusOnMount } from '../../ui/focus';
import type { Enrollment, RecoveryCodes } from './actions';

type Action<T = undefined> = (previous: ActionState<T>, form: FormData) => Promise<ActionState<T>>;

interface TwoFactorBlockProps {
  readonly enabled: boolean;
  readonly recoveryCodesRemaining: number;
  readonly csrf: Csrf;
  readonly startEnrollment: Action<Enrollment>;
  readonly confirmEnrollment: Action<RecoveryCodes>;
  readonly regenerateRecoveryCodes: Action<RecoveryCodes>;
  readonly disableTwoFactor: Action;
  readonly forgetDevices: Action;
}

/**
 * Setting up, using and turning off the second factor. The pending key and
 * the recovery codes live in this component's state: they are shown once,
 * and an action that renews the session re-renders the page around them.
 */
export function TwoFactorBlock(props: TwoFactorBlockProps) {
  const { enabled, recoveryCodesRemaining, csrf } = props;
  const router = useRouter();
  const [enrollment, setEnrollment] = useState<Enrollment | null>(null);
  const [codes, setCodes] = useState<readonly string[] | null>(null);

  const onEnrollment = useCallback((value: Enrollment | undefined) => {
    if (value !== undefined) setEnrollment(value);
  }, []);
  const onCodes = useCallback((value: RecoveryCodes | undefined) => {
    if (value === undefined) return;

    setEnrollment(null);
    setCodes(value.recoveryCodes);
  }, []);
  const onCancelled = useCallback(() => setEnrollment(null), []);

  const saved = () => {
    setCodes(null);
    // Now the page may show the new state: on, with a full set of codes.
    router.refresh();
  };

  let body;

  if (codes !== null) {
    body = (
      <div className="stack">
        <p>
          Save these recovery codes somewhere safe, away from your phone. Each one signs you in
          once. They are shown only now.
        </p>
        <ul
          ref={focusOnMount}
          tabIndex={-1}
          className="codes"
          aria-label="Recovery codes"
          data-testid="recovery-codes"
        >
          {codes.map((code) => (
            <li key={code}>{code}</li>
          ))}
        </ul>
        <div className="row">
          <button type="button" className="button" onClick={saved}>
            I have saved them
          </button>
          <CopyButton label="Copy the codes" text={codes.join('\n')} />
        </div>
      </div>
    );
  } else if (enrollment !== null) {
    // Before `enabled`: confirming turns it on and renews the session, so the
    // page re-renders as on before the confirm form reports its codes. The
    // form must still be mounted then.
    body = (
      <ol className="steps">
        <li>
          <p>Scan this code with your authenticator app.</p>
          <div className="enroll-key">
            <QrCode text={enrollment.uri} label="QR code of the key for your authenticator app" />
            <div className="enroll-manual">
              <p className="hint">No camera? Type this key instead:</p>
              <code className="secret" data-testid="totp-secret">
                {enrollment.secret}
              </code>
              <CopyButton label="Copy the key" text={enrollment.secret} />
            </div>
          </div>
        </li>
        <li>
          <p>Enter the 6-digit code the app shows for this account.</p>
          <ActionForm
            action={props.confirmEnrollment}
            csrf={csrf}
            label="Turn on two-step sign-in"
            submit="Turn on"
            busy="Checking…"
            onSuccess={onCodes}
          >
            <Field
              name="code"
              label="Code the app shows"
              autoComplete="one-time-code"
              inputMode="numeric"
              maxLength={6}
              pattern="[0-9]{6}"
            />
          </ActionForm>
          <ActionForm
            action={props.disableTwoFactor}
            csrf={csrf}
            className="form secondary-form"
            label="Cancel setup"
            submit="Cancel setup"
            busy="Cancelling…"
            tone="secondary"
            purpose="cancel the setup"
            onSuccess={onCancelled}
          />
        </li>
      </ol>
    );
  } else if (enabled) {
    body = (
      <div className="actions">
        <ActionForm
          action={props.regenerateRecoveryCodes}
          csrf={csrf}
          label="New recovery codes"
          submit="New recovery codes"
          busy="Making codes…"
          tone="secondary"
          purpose="replace your recovery codes"
          onSuccess={onCodes}
        />
        <ActionForm
          action={props.forgetDevices}
          csrf={csrf}
          label="Forget remembered devices"
          submit="Forget remembered devices"
          busy="Forgetting…"
          tone="secondary"
          purpose="forget remembered devices"
        />
        <ActionForm
          action={props.disableTwoFactor}
          csrf={csrf}
          label="Turn off two-step sign-in"
          submit="Turn off two-step sign-in"
          busy="Turning off…"
          tone="danger"
          purpose="turn off two-step sign-in"
        />
      </div>
    );
  } else {
    body = (
      <ActionForm
        action={props.startEnrollment}
        csrf={csrf}
        label="Set up two-step sign-in"
        submit="Set up two-step sign-in"
        busy="Making a key…"
        purpose="set up two-step sign-in"
        onSuccess={onEnrollment}
      />
    );
  }

  return (
    <Block
      title="Two-step sign-in"
      description="After your password, a code from an authenticator app. Recovery codes cover a lost phone."
      status={<Badge ok={enabled}>{enabled ? 'On' : 'Off'}</Badge>}
    >
      {enabled && codes === null && enrollment === null ? (
        <p className="hint">
          {recoveryCodesRemaining === 1
            ? '1 recovery code left.'
            : `${recoveryCodesRemaining} recovery codes left.`}
        </p>
      ) : null}
      {body}
    </Block>
  );
}
