// A failure held in a `let` and copied out with a rest pattern before it
// is re-coded.
import { fail, ok, type AuthResult, type AuthFailure } from '../../../../src/shared/errors';

export function settle(flag: boolean): AuthFailure | null {
  let outcome: AuthResult<void>;

  outcome = ok();

  if (flag) outcome = fail('invalid_token', 'fixture_let_rest');

  if (outcome.ok) return null;

  const { retryAfterSeconds, ...failure } = outcome;

  return retryAfterSeconds ? null : fail('forbidden', failure.reason);
}
