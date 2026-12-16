// A failure written as a literal in a function typed `AuthResult<T>`: the
// contextual type is a union, and only its failure member has a `reason`.
import type { AuthResult } from '../../../src/shared/errors';

export function unionReturn(): AuthResult<string> {
  return { ok: false, code: 'forbidden', reason: 'invalid_credentials' };
}
