// A failure written as a literal at a character offset that falls inside the
// span of a door (`fail` in shared/errors.ts) in its own file. The walk must
// compare offsets only within one file, so this literal is still walked.
// The padding below moves the literal into that window; keep it in place.
// padding padding padding padding padding padding padding padding padding
// padding padding padding padding padding padding padding padding padding
// padding padding padding padding padding padding padding padding padding
// padding padding padding padding padding padding padding padding padding
// padding padding padding padding padding padding padding padding padding
// padding padding padding padding padding padding padding padding padding
// padding padding padding padding padding padding padding padding padding
// padding padding padding padding padding padding padding padding padding
// padding padding padding padding padding padding padding padding padding
// padding padding padding padding padding padding padding padding padding
// padding padding padding padding padding padding padding padding padding
// padding padding padding padding padding padding padding padding padding
// padding padding padding padding padding padding padding padding padding
// padding padding padding padding padding padding padding padding padding
// padding padding padding padding padding padding padding padding padding
import type { AuthFailure } from '../../../src/shared/errors';

export function paddedIntoDoor(): AuthFailure {
  return { ok: false, code: 'forbidden', reason: 'invalid_credentials' };
}
