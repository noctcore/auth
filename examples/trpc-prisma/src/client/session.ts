// Who is signed in, as the server last said, and the hand-over between the
// sign-in and second-factor screens. Held in memory only: nothing about the
// session goes into localStorage, sessionStorage or the URL. The session
// itself is an HttpOnly cookie this code never sees.
import { api } from './trpc';

export interface User {
  readonly id: string;
  readonly email: string;
  readonly emailVerified: boolean;
}

export interface SessionState {
  readonly user: User | null;
  readonly emailVerification: 'code' | 'link';
}

let state: SessionState = { user: null, emailVerification: 'link' };

export function currentSession(): SessionState {
  return state;
}

/** Asks the server (the `session` query, which also hands out the CSRF cookie). */
export async function refreshSession(): Promise<SessionState> {
  state = await api.session.query();

  return state;
}

export function forgetUser(): void {
  state = { ...state, user: null };
}

// #region challenge
export interface PendingChallenge {
  readonly challenge: string;
  readonly methods: readonly string[];
}

let pending: PendingChallenge | null = null;

/** The second-factor challenge a sign-in returned, until the challenge screen uses it. */
export function holdChallenge(challenge: PendingChallenge | null): void {
  pending = challenge;
}

export function pendingChallenge(): PendingChallenge | null {
  return pending;
}
// #endregion challenge
