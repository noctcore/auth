// A refusal spread into a failure under another code: its reason is paired
// with the code laid over it.
import { refuse, type Refusal } from '../../../../src/core/hooks';
import type { AuthFailure } from '../../../../src/shared/errors';

function check(flag: boolean): Refusal | null {
  return flag ? refuse('fixture_spread_refusal', 'forbidden') : null;
}

export function act(flag: boolean): AuthFailure | null {
  const refusal = check(flag);

  return refusal ? { ok: false, ...refusal, code: 'self_target' } : null;
}
