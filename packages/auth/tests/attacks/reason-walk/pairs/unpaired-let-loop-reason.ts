// A reason read from a `let` loop variable over plain strings: the values
// the loop gives it are not followed (only the assignment below would be),
// so the pairing reports the failure written with it.
import { fail, type AuthFailure } from '../../../../src/shared/errors';

const causes: string[] = ['fixture_let_loop_reason'];

export function first(): AuthFailure | null {
  for (let cause of causes) {
    if (cause === '') cause = 'fixture_let_loop_empty';

    return fail('forbidden', cause);
  }

  return null;
}
