import { ActionForm } from '@/app/action-form';
import { resetPassword } from '@/app/reset/actions';
import { csrfField } from '@/lib/csrf';
import { TokenFromFragment } from './token-from-fragment';

// The link carries the token in its fragment (`/reset-password#<token>`),
// which the browser never sends to a server, a proxy or a log. A Client
// Component copies it into the form.
export default async function ResetPasswordPage() {
  return (
    <main>
      <h1>Choose a new password</h1>
      <ActionForm action={resetPassword} csrf={await csrfField()} label="Set the new password">
        <TokenFromFragment />
        <label>
          New password{' '}
          <input name="password" type="password" autoComplete="new-password" required />
        </label>
        <button type="submit">Set the new password</button>
      </ActionForm>
    </main>
  );
}
