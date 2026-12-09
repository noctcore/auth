// Fonts are bundled, so the page loads nothing from another origin (the CSP
// in src/lib/csp.ts allows only its own).
import '@fontsource-variable/manrope';
import '@fontsource/dm-mono/400.css';
import './globals.css';
import type { Metadata, Viewport } from 'next';
import type { ReactNode } from 'react';
import { signOut } from '@/app/account/actions';
import { nextAuth } from '@/lib/auth';
import { csrfField } from '@/lib/csrf';
import { ROUTES } from '@/lib/routes';
import { TopNav } from './ui/top-nav';

export const metadata: Metadata = {
  title: { default: 'noctcore Next.js kit', template: '%s · noctcore Next.js kit' },
  description: 'Sign-in, two-step sign-in, GitHub and API keys on @noctcore/auth-nextjs.',
};

export const viewport: Viewport = { colorScheme: 'dark light' };

export default async function RootLayout({ children }: { readonly children: ReactNode }) {
  const signedIn = await nextAuth.getSession();

  return (
    <html lang="en">
      <body>
        <a className="skip" href="#main">
          Skip to content
        </a>
        <header className="topbar">
          <a className="brand" href={ROUTES.home}>
            {/* Decorative: the link's name is the text beside it. */}
            <img className="brand-mark" src="/icon.svg" alt="" width={28} height={28} />
            <span className="brand-name">noctcore</span>
            <span className="brand-kit">Next.js kit</span>
          </a>
          <TopNav signedIn={signedIn !== null} signOut={signOut} csrf={await csrfField()} />
        </header>
        {children}
        <footer className="footer">
          <p>
            Next.js 16 App Router on @noctcore/auth-nextjs, Prisma for the data, Redis for sessions.
          </p>
        </footer>
      </body>
    </html>
  );
}
