'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';

/** A link in the top bar, marked as the current page when it is. */
export function NavLink({ href, children }: { readonly href: string; readonly children: string }) {
  const current = usePathname() === href;

  return (
    <Link href={href} aria-current={current ? 'page' : undefined} prefetch={false}>
      {children}
    </Link>
  );
}
