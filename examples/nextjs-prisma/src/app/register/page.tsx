import { ActionForm } from '@/app/action-form';
import { csrfField } from '@/lib/csrf';
import { register } from './actions';

export default async function RegisterPage() {
  return (
    <main>
      <h1>Register</h1>
      <ActionForm action={register} csrf={await csrfField()} label="Register">
        <label>
          Email <input name="email" type="email" autoComplete="email" required />
        </label>
        <label>
          Password <input name="password" type="password" autoComplete="new-password" required />
        </label>
        <button type="submit">Create account</button>
      </ActionForm>
    </main>
  );
}
