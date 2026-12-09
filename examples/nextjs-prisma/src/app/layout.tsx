import type { ReactNode } from 'react';
import { nextAuth } from '@/lib/auth';

export const metadata = { title: 'noctcore auth on Next.js' };

export default async function RootLayout({ children }: { readonly children: ReactNode }) {
  const signedIn = await nextAuth.getSession();

  return (
    <html lang="en">
      <head>
        {/* Just enough layout to read the forms: this app is about the server side. */}
        <style>{`
          body { font-family: system-ui, sans-serif; max-width: 40rem; margin: 2rem auto; padding: 0 1rem; line-height: 1.5; }
          nav { display: flex; gap: 1rem; }
          fieldset { border: 0; padding: 0; margin: 0; display: grid; gap: 0.5rem; justify-items: start; }
          label { display: grid; gap: 0.25rem; }
          label:has(> input[type='checkbox']) { display: flex; gap: 0.5rem; align-items: center; }
          [role='alert'] { color: #b00020; }
        `}</style>
      </head>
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
