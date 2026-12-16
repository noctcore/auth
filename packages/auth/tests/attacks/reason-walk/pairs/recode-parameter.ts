// One helper writes every failure: each call pairs its own code and reason,
// never one call's code with another call's reason.
import { fail, type AuthFailure } from '../../../../src/shared/errors';
import type { AuthErrorCode } from '../../../../src/shared/result-codes';

function refused(code: AuthErrorCode, reason: string): AuthFailure {
  return fail(code, reason);
}

export const first = (): AuthFailure => refused('forbidden', 'fixture_parameter_a');

export const second = (): AuthFailure => refused('last_admin', 'fixture_parameter_b');
