// The shell: skip link, top bar, the screen, footer. The fonts are bundled
// from node_modules, so the page loads nothing from another origin (the CSP
// in src/lib/security-headers.ts allows only its own).
import '@fontsource-variable/manrope';
import '@fontsource/dm-mono/400.css';
import './globals.css';
import type { Metadata, Viewport } from 'next';
import type { ReactNode } from 'react';
import { signOut } from '@/app/account/actions';
import { nextAuth } from '@/lib/auth';
import { csrfField } from '@/lib/csrf';
import { ActionForm } from './ui/action-form';
import { NavLink } from './ui/nav-link';

export const metadata: Metadata = {
  title: { template: '%s · noctcore Next.js kit', default: 'noctcore Next.js kit' },
  icons: { icon: { url: '/favicon.svg', type: 'image/svg+xml' } },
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
          <a className="brand" href="/">
            {/* Decorative: the name next to it says it. */}
            <img className="brand-mark" src="/favicon.svg" alt="" width={28} height={28} />
            <span className="brand-name">noctcore</span>
            <span className="brand-kit">Next.js + Drizzle kit</span>
          </a>
          <nav className="topnav" aria-label="Account">
            {signedIn ? (
              <>
                <NavLink href="/account">Account</NavLink>
                <ActionForm
                  action={signOut}
                  csrf={await csrfField()}
                  label="Sign out"
                  className="inline-form"
                >
                  <button type="submit" className="link-button">
                    Sign out
                  </button>
                </ActionForm>
              </>
            ) : (
              <>
                <NavLink href="/login">Sign in</NavLink>
                <NavLink href="/register">Create account</NavLink>
              </>
            )}
          </nav>
        </header>
        <main id="main" tabIndex={-1}>
          {children}
        </main>
        <footer className="footer">
          <p>Next.js 16 App Router on Server Actions, every store on PostgreSQL through Drizzle.</p>
        </footer>
      </body>
    </html>
  );
}
