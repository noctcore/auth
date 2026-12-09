import { redirect } from 'next/navigation';
import { ActionForm } from '@/app/action-form';
import { auth, nextAuth } from '@/lib/auth';
import { csrfField } from '@/lib/csrf';
import { revokeSession, signOut } from './actions';

export default async function AccountPage() {
  // Validated through the core on this request, whether or not the proxy ran.
  const signedIn = await nextAuth.requireSession();

  // The page decides what a refusal means; redirect() throws by design.
  if (!signedIn.ok) redirect('/login');

  const { session, user } = signedIn.value;
  const sessions = await auth.sessions.list(session);
  const csrf = await csrfField();

  return (
    <main>
      <h1>Account</h1>
      {/* Fields, not the user record: only what is rendered reaches the page. */}
      <p data-testid="email">Signed in as {user.email}</p>

      <h2>Sessions</h2>
      <ul aria-label="Sessions">
        {sessions.map((listed) => (
          <li key={listed.handle}>
            {listed.userAgent}, last active {new Date(listed.lastActiveAt).toISOString()}
            {listed.current ? (
              ' (this browser)'
            ) : (
              <ActionForm action={revokeSession} csrf={csrf} label="Sign out that device">
                <input type="hidden" name="handle" value={listed.handle} />
                <button type="submit">Sign out that device</button>
              </ActionForm>
            )}
          </li>
        ))}
      </ul>

      <ActionForm action={signOut} csrf={csrf} label="Sign out">
        <button type="submit">Sign out</button>
      </ActionForm>
    </main>
  );
}
