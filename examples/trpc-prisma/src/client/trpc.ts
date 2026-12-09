// The tRPC client, as the adapter's guide sets it up.
import {
  createTRPCClient,
  httpBatchStreamLink,
  httpLink,
  splitLink,
  TRPCClientError,
  type TRPCLink,
} from '@trpc/client';
import { observable } from '@trpc/server/observable';
import type { AppRouter } from '../server/router';
import { CSRF_HEADER, readCsrfToken } from './csrf';

// #region client
const url = '/trpc';

// The CSRF token is echoed on every request; mutations are refused without it.
const headers = () => ({ [CSRF_HEADER]: readCsrfToken() });

// #region session-link
/** Procedures where session_expired is an answer about the input, not about this browser's session. */
const NOT_ABOUT_THIS_SESSION = new Set(['verifyEmailLink', 'login', 'secondFactor']);

type SessionEndedListener = () => void;

const listeners = new Set<SessionEndedListener>();

/** Called when a call says this browser's session is gone (revoked elsewhere, expired). */
export function onSessionEnded(listener: SessionEndedListener): void {
  listeners.add(listener);
}

/** Watches every answer for `session_expired` on a call that needed this session. */
const sessionLink: TRPCLink<AppRouter> =
  () =>
  ({ op, next }) =>
    observable((observer) =>
      next(op).subscribe({
        next: (value) => observer.next(value),
        complete: () => observer.complete(),
        error: (error) => {
          if (authCode(error) === 'session_expired' && !NOT_ABOUT_THIS_SESSION.has(op.path))
            for (const listener of listeners) listener();

          observer.error(error);
        },
      }),
    );
// #endregion session-link

export const api = createTRPCClient<AppRouter>({
  links: [
    sessionLink,
    splitLink({
      // A streamed batch sends its headers before any procedure runs, so a
      // procedure that sets a cookie cannot go through it. Mutations go one
      // per request: two sign-ins in one batch would both run.
      condition: (op) => op.type === 'mutation',
      true: httpLink({ url, headers }),
      false: httpBatchStreamLink({ url, headers }),
    }),
  ],
});
// #endregion client

/** The public code of a refusal (`invalid_credentials`, `internal`...), or null for anything else. */
export function authCode(error: unknown): string | null {
  if (!(error instanceof TRPCClientError)) return null;

  const data = (error as TRPCClientError<AppRouter>).data;

  return data?.auth?.code ?? null;
}

export { TRPCClientError };
