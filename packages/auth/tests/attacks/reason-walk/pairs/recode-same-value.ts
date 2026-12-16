// A refusal answered under a code read from the refusal itself: the default
// code is re-coded, any other kept. Both reads are of one refusal.
import { refuse, type Refusal } from '../../../../src/core/hooks';
import { fail, type AuthFailure } from '../../../../src/shared/errors';

function answer(refusal: Refusal): AuthFailure {
  return fail(
    refusal.code === 'invalid_credentials' ? 'session_expired' : refusal.code,
    refusal.reason,
  );
}

export const defaulted = (): AuthFailure => answer(refuse('fixture_same_a'));

export const coded = (): AuthFailure => answer(refuse('fixture_same_b', 'forbidden'));
