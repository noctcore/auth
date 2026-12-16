// A failure literal that takes its reason from a spread.
import type { AuthFailure } from '../../../src/shared/errors';

const base = { code: 'forbidden', reason: 'invalid_credentials' } as const;

export function spread(): AuthFailure {
  return { ok: false, ...base };
}
