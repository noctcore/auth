import { ActionForm } from '@/app/action-form';
import { csrfField } from '@/lib/csrf';
import { login } from './actions';

export default async function LoginPage() {
  return (
    <main>
      <h1>Sign in</h1>
      <ActionForm action={login} csrf={await csrfField()} label="Sign in">
        <label>
          Email <input name="email" type="email" autoComplete="email" required />
        </label>
        <label>
          Password{' '}
          <input name="password" type="password" autoComplete="current-password" required />
        </label>
        <label>
          <input name="rememberMe" type="checkbox" /> Remember me
        </label>
        <button type="submit">Sign in</button>
      </ActionForm>
      <p>
        <a href="/reset">Forgot your password?</a>
      </p>
    </main>
  );
}
