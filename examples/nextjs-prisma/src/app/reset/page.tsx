import { ActionForm } from '@/app/action-form';
import { csrfField } from '@/lib/csrf';
import { requestReset } from './actions';

export default async function ResetPage() {
  return (
    <main>
      <h1>Reset your password</h1>
      <ActionForm action={requestReset} csrf={await csrfField()} label="Send a reset link">
        <label>
          Email <input name="email" type="email" autoComplete="email" required />
        </label>
        <button type="submit">Send a reset link</button>
      </ActionForm>
    </main>
  );
}
