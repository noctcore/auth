// The literal handed to `Promise.resolve`: the contextual type is the union
// or a promise of it.
import type { AuthResult } from '../../../src/shared/errors';

export function promiseResolve(): Promise<AuthResult<string>> {
  return Promise.resolve({ ok: false, code: 'forbidden', reason: 'invalid_credentials' });
}
