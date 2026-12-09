'use client';

import Link from 'next/link';
import { ActionForm, type ActionState } from '@/app/ui/action-form';
import { useFragmentToken } from '@/app/ui/fragment-token';
import { Submit } from '@/app/ui/submit';
import { CONFIRMED } from '@/lib/messages';

interface VerifyFormProps {
  readonly action: (previous: ActionState, form: FormData) => Promise<ActionState>;
  readonly csrf: { readonly name: string; readonly token: string | null };
}

export function VerifyForm({ action, csrf }: VerifyFormProps) {
  const token = useFragmentToken();

  if (token === undefined) return <p className="lead">Reading the link…</p>;

  if (token === null) {
    return (
      <p className="lead">
        This link is incomplete. Open the link from the mail again, or send a new one from your
        account.
      </p>
    );
  }

  return (
    <>
      <p className="lead">One click and this address is confirmed for your account.</p>
      <ActionForm
        action={action}
        csrf={csrf}
        label="Confirm my address"
        done={(message) => (
          <>
            <p>{message}</p>
            {message === CONFIRMED.signedIn ? (
              <Link className="button" href="/account" prefetch={false}>
                Go to your account
              </Link>
            ) : (
              <Link className="button" href="/login" prefetch={false}>
                Sign in
              </Link>
            )}
          </>
        )}
      >
        <input type="hidden" name="token" value={token} />
        <div className="form-actions">
          <Submit label="Confirm my address" busy="Confirming…" />
        </div>
      </ActionForm>
    </>
  );
}
