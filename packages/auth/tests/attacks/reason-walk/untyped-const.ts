// A failure built as an untyped const and returned where `AuthFailure` is
// expected: the literal has no contextual type of its own.
import type { AuthFailure } from '../../../src/shared/errors';

export function untypedConst(): AuthFailure {
  const failure = { ok: false, code: 'forbidden', reason: 'invalid_credentials' } as const;

  return failure;
}
