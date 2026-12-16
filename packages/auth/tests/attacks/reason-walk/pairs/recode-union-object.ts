// A helper's own refusal shape, a union of code and reason pairs: each
// reason keeps the code it is written with.
import { fail, type AuthFailure } from '../../../../src/shared/errors';

function settled(
  count: number,
):
  | { readonly code: 'session_expired'; readonly reason: 'fixture_union_a' }
  | { readonly code: 'forbidden'; readonly reason: 'fixture_union_b' }
  | null {
  if (count === 0) return { code: 'session_expired', reason: 'fixture_union_a' };

  return count > 1 ? { code: 'forbidden', reason: 'fixture_union_b' } : null;
}

export function create(count: number): AuthFailure | null {
  const after = settled(count);

  return after ? fail(after.code, after.reason) : null;
}
