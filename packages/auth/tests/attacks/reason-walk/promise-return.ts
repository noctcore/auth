// The same literal in an async function: the contextual type is the union
// inside `Promise<AuthResult<T>>`.
import type { AuthResult } from '../../../src/shared/errors';

export async function promiseReturn(wait: Promise<void>): Promise<AuthResult<string>> {
  await wait;

  return { ok: false, code: 'forbidden', reason: 'invalid_credentials' };
}
