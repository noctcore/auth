// A door bound to its arguments, then called.
import { fail, type AuthFailure } from '../../../src/shared/errors';

export function doorBind(): AuthFailure {
  return fail.bind(undefined, 'forbidden', 'invalid_credentials')();
}
