// A door passed as a callback, renamed on import: its caller writes the reason.
import { fail as door, type AuthFailure } from '../../../src/shared/errors';
import type { AuthErrorCode } from '../../../src/shared/result-codes';

function withDoor(write: (code: AuthErrorCode, reason: string) => AuthFailure): AuthFailure {
  return write('forbidden', 'invalid_credentials');
}

export function doorCallback(): AuthFailure {
  return withDoor(door);
}
