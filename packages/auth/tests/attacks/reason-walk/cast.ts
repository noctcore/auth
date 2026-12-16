// A failure literal cast through `unknown`: the literal has no contextual
// type, only the cast names `AuthFailure`.
import type { AuthFailure } from '../../../src/shared/errors';

export function cast(): AuthFailure {
  return { ok: false, code: 'forbidden', reason: 'invalid_credentials' } as unknown as AuthFailure;
}
