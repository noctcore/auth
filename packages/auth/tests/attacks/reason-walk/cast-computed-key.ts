// A failure literal with a computed key the walk cannot name, cast through
// `unknown`: the literal's type lists no `reason`, but at run time the key
// can be `reason`.
import type { AuthFailure } from '../../../src/shared/errors';

export function castComputedKey(key: string): AuthFailure {
  return { ok: false, code: 'forbidden', [key]: 'invalid_credentials' } as unknown as AuthFailure;
}
