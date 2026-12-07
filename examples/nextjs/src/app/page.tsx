import { nextAuth } from '@/lib/auth';

export default async function Home() {
  const signedIn = await nextAuth.getSession();

  return (
    <main>
      <h1>noctcore auth on Next.js</h1>
      <p>{signedIn ? `Signed in as ${signedIn.user.email}` : 'Signed out'}</p>
    </main>
  );
}
