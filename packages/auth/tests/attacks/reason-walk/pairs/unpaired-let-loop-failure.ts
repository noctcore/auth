// A failure read from a `let` loop variable: the values the loop gives it
// are not followed (only the assignment below would be), so the pairing
// reports the failure built from it.
import { fail, type AuthFailure } from '../../../../src/shared/errors';

const pending: AuthFailure[] = [fail('invalid_token', 'fixture_let_loop_failure')];

export function first(fallback: boolean): AuthFailure | null {
  for (let failure of pending) {
    if (fallback) failure = fail('invalid_token', 'fixture_let_loop_assigned');

    return fail('forbidden', failure.reason);
  }

  return null;
}
