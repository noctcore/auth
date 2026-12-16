import { fail, type AuthFailure } from './errors';

/**
 * The user a caller-supplied session names, for a plugin method that reads it
 * before the session is checked; nothing for a value that is no session
 * object or whose user id is not a string (a plain JavaScript caller's).
 */
export function sessionUserId(session: unknown): string | undefined {
  if (typeof session !== 'object' || session === null) return undefined;

  const { userId } = session as { userId?: unknown };

  return typeof userId === 'string' ? userId : undefined;
}

/**
 * The `session_expired` answer for a value that is no session (not an object,
 * or an id or user id that is not a string), to return before a plugin method
 * reads a field off its session; null otherwise. Writes nothing itself: the
 * caller writes the refusal row, with no userId (the value names no user).
 */
export function unnamedSession(session: unknown): AuthFailure | null {
  const id =
    typeof session === 'object' && session !== null ? (session as { id?: unknown }).id : null;

  return typeof id === 'string' && sessionUserId(session) !== undefined
    ? null
    : fail('session_expired', 'session_not_active');
}
