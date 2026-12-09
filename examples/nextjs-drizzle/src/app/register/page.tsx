import type { Metadata } from 'next';
import { redirect } from 'next/navigation';
import { Screen } from '@/app/ui/screen';
import { nextAuth } from '@/lib/auth';
import { csrfField } from '@/lib/csrf';
import { register } from './actions';
import { RegisterForm } from './register-form';

export const metadata: Metadata = { title: 'Create an account' };

export default async function RegisterPage() {
  if (await nextAuth.getSession()) redirect('/account');

  return (
    <Screen
      title="Create an account"
      lead="Use an address you can open: the link to confirm it goes there."
      files={['src/app/register/actions.ts', 'src/lib/auth.ts']}
      notes={[
        {
          term: 'One answer for every address',
          text: 'A free address and a taken one get the same answer. The owner of a taken address gets a mail saying so, instead of the page telling a stranger.',
        },
        {
          term: 'Argon2id',
          text: 'The password is hashed with `argon2id()` before it reaches the `users` table, so a leaked table cannot be read back.',
        },
        {
          term: 'Your own users table',
          text: 'The Drizzle user store writes the app’s own `users` table through a column map (`drizzleStores` in `src/lib/auth.ts`), next to the app’s `role` column.',
        },
      ]}
    >
      <RegisterForm action={register} csrf={await csrfField()} />
    </Screen>
  );
}
