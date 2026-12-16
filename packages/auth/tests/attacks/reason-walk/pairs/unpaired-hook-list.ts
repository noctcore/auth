// Hooks from a list the walk cannot name (a parameter no call fills): the
// pairing reports the failure built from their refusal.
import type { HookResult } from '../../../../src/core/hooks';
import { fail, type AuthFailure } from '../../../../src/shared/errors';

export async function run(
  list: ReadonlyArray<() => Promise<HookResult>>,
): Promise<AuthFailure | null> {
  for (const hook of list) {
    const refusal = await hook();

    if (refusal) return fail('forbidden', refusal.reason);
  }

  return null;
}
