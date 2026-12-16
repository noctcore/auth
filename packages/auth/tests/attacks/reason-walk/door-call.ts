// A door called through `Function.prototype.call`.
import { fail, type AuthFailure } from '../../../src/shared/errors';

export function doorCall(): AuthFailure {
  return fail.call(undefined, 'forbidden', 'invalid_credentials');
}
