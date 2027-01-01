import { redirect } from 'next/navigation';
import { nextAuth } from '../../nextjs/lib/auth';

// app/account/password/page.tsx: reachable while `change-password` is owed.
export default async function ChangePasswordPage() {
  const signedIn = await nextAuth.requireSession({ allowActions: ['change-password'] });

  if (!signedIn.ok) redirect('/login');

  return <main>{/* The form posts to changePassword, with the CSRF token. */}</main>;
}
