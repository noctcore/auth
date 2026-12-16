// A helper that writes its parameter as a reason, called directly once and
// also passed as a callback, so some of its callers are unknown.
import { fail, type AuthFailure } from '../../../src/shared/errors';

function helper(reason: string): AuthFailure {
  return fail('forbidden', reason);
}

export function callback(): AuthFailure[] {
  return [helper('denied_by_fixture'), ...['invalid_credentials'].map(helper)];
}
