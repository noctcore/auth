// A door called with its arguments spread from a tuple.
import { fail, type AuthFailure } from '../../../src/shared/errors';

const pair = ['forbidden', 'invalid_credentials'] as const;

export function doorSpread(): AuthFailure {
  return fail(...pair);
}
