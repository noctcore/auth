// A failure literal whose reason sits under a computed key: the key is the
// text `reason`, written as `['reason']`.
import type { AuthFailure } from '../../../src/shared/errors';

export function computedKey(): AuthFailure {
  return { ok: false, code: 'forbidden', ['reason']: 'invalid_credentials' };
}
