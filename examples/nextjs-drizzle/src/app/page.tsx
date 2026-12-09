import { redirect } from 'next/navigation';
import { nextAuth } from '@/lib/auth';

// The home page is a fork: the account when signed in, sign-in otherwise.
export default async function Home() {
  redirect((await nextAuth.getSession()) ? '/account' : '/login');
}
