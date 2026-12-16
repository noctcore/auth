// A reason a helper works out and returns as a string.
import { fail, type AuthFailure } from '../../../../src/shared/errors';

function cause(count: number): string | null {
  if (count > 1) return 'fixture_helper_many';

  return count === 1 ? 'fixture_helper_one' : null;
}

export function check(count: number): AuthFailure | null {
  const found = cause(count);

  return found ? fail('invalid_token', found) : null;
}
