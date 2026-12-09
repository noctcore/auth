'use client';

import { usePathname } from 'next/navigation';
import { startTransition, useActionState, type FormEvent } from 'react';
import type { ActionState } from '@/lib/action-state';
import { ROUTES } from '@/lib/routes';
import type { Csrf } from './action-form';

interface TopNavProps {
  readonly signedIn: boolean;
  readonly signOut: (previous: ActionState, form: FormData) => Promise<ActionState>;
  readonly csrf: Csrf;
}

/** The header links, with the current page marked, and the sign-out button. */
export function TopNav({ signedIn, signOut, csrf }: TopNavProps) {
  const path = usePathname();
  const [state, dispatch, pending] = useActionState(signOut, null);

  const link = (href: string, label: string) => (
    <a href={href} aria-current={path === href ? 'page' : undefined}>
      {label}
    </a>
  );

  if (!signedIn)
    return (
      <nav className="topnav" aria-label="Account">
        {link(ROUTES.signIn, 'Sign in')}
        {link(ROUTES.register, 'Create account')}
      </nav>
    );

  const send = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();

    const data = new FormData(event.currentTarget);

    startTransition(() => dispatch(data));
  };

  return (
    <nav className="topnav" aria-label="Account">
      {link(ROUTES.account, 'Account')}
      <form action={dispatch} onSubmit={send} aria-label="Sign out" className="nav-form">
        <input type="hidden" name={csrf.name} value={csrf.token ?? ''} />
        <button type="submit" className="link-button" disabled={pending}>
          {pending ? 'Signing out…' : 'Sign out'}
        </button>
        {state?.ok === false ? (
          <span role="alert" className="visually-hidden">
            Signing out did not work. Try again.
          </span>
        ) : null}
      </form>
    </nav>
  );
}
