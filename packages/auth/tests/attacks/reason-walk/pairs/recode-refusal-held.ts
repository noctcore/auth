// A refusal spread into a failure under another code, held in an untyped
// `const` where no failure is expected and only then returned: its reason is
// paired with the code laid over it.
import { refuse, type Refusal } from '../../../../src/core/hooks';
import type { AuthFailure } from '../../../../src/shared/errors';

function check(flag: boolean): Refusal | null {
  return flag ? refuse('fixture_refusal_held', 'forbidden') : null;
}

export function act(flag: boolean): AuthFailure | null {
  const refusal = check(flag);

  if (!refusal) return null;

  const failure = { ok: false as const, ...refusal, code: 'self_target' as const };

  return failure;
}
