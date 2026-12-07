import type { ReactNode } from 'react';
import { nextAuth } from '@/lib/auth';

export const metadata = { title: 'noctcore auth on Next.js' };

export default async function RootLayout({ children }: { readonly children: ReactNode }) {
  const signedIn = await nextAuth.getSession();

  return (
    <html lang="en">
      <body>
        <nav>
          <a href="/">Home</a>{' '}
          {signedIn ? (
            <a href="/account">Account</a>
          ) : (
            <>
              <a href="/register">Register</a> <a href="/login">Sign in</a>
            </>
          )}
        </nav>
        {children}
      </body>
    </html>
  );
}
