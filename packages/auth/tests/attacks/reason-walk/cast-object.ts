// A failure literal cast to `object` and then to `AuthFailure`: the middle
// type has no `reason`, so the literal's own one is hidden from it.
import type { AuthFailure } from '../../../src/shared/errors';

export function castObject(): AuthFailure {
  return { ok: false, code: 'forbidden', reason: 'invalid_credentials' } as object as AuthFailure;
}
