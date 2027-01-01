import { redirect } from 'next/navigation';
import { nextAuth } from '../../nextjs/lib/auth';

/**
 * For every other page: a session that owes an action is refused with
 * `action_required`, and sent to the page that lists what it owes (one that
 * calls `requireSession({ allowActions: ['*'] })`).
 */
export async function requireOpenSession() {
  const signedIn = await nextAuth.requireSession();

  if (!signedIn.ok && signedIn.code === 'action_required') redirect('/account/actions');
  if (!signedIn.ok) redirect('/login');

  return signedIn.value;
}
