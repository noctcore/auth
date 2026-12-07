import { redirect } from 'next/navigation';
import { auth, nextAuth } from '../../lib/auth';
import { ActionForm } from '../action-form';
import { revokeSession, signOut } from './actions';

export default async function AccountPage() {
  // Validated through the core on this request, whether or not the proxy ran.
  const signedIn = await nextAuth.requireSession();

  // The page decides what a refusal means; redirect() throws by design.
  if (!signedIn.ok) redirect('/login');

  const { session, user } = signedIn.value;
  const sessions = await auth.sessions.list(session);
  const csrf = { name: nextAuth.csrfFieldName, token: await nextAuth.csrfToken() };

  return (
    <main>
      {/* Fields, not the user record: only what is rendered reaches the page. */}
      <p>Signed in as {user.email}</p>

      <ul>
        {sessions.map((listed) => (
          <li key={listed.handle}>
            {listed.userAgent}, last active {new Date(listed.lastActiveAt).toISOString()}
            {listed.current ? (
              ' (this browser)'
            ) : (
              <ActionForm action={revokeSession} csrf={csrf}>
                <input type="hidden" name="handle" value={listed.handle} />
                <button type="submit">Sign out that device</button>
              </ActionForm>
            )}
          </li>
        ))}
      </ul>

      <ActionForm action={signOut} csrf={csrf}>
        <button type="submit">Sign out</button>
      </ActionForm>
    </main>
  );
}
