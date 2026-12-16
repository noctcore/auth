// A failure literal with a computed key the walk cannot name: at run time it
// can be `reason` and replace the one written before it.
import type { AuthFailure } from '../../../src/shared/errors';

export function computedUnknownKey(key: string): AuthFailure {
  return {
    ok: false,
    code: 'forbidden',
    reason: 'denied_by_fixture',
    [key]: 'invalid_credentials',
  };
}
