// A failure from a callback, re-coded: its writer is not in the source the
// walk reads, so the pairing reports it.
import { fail, type AuthFailure } from '../../../../src/shared/errors';

export function recode(check: () => AuthFailure): AuthFailure {
  const failure = check();

  return fail('forbidden', failure.reason);
}
