// A hook's refusal re-coded by the flow that calls the hook list: paired
// with the refusals of the hooks registered on that list, and with an app
// hook's.
import { refuse, type HookInput, type HookLists } from '../../../../src/core/hooks';
import type { AuthUser } from '../../../../src/ports/stores';
import { fail, type AuthFailure } from '../../../../src/shared/errors';

export const registered: HookInput<AuthUser, unknown> = {
  beforeEmailChange: () => refuse('fixture_hook_registered', 'forbidden'),
};

export async function change(hooks: HookLists<AuthUser, unknown>): Promise<AuthFailure | null> {
  for (const hook of hooks.beforeEmailChange) {
    const refusal = await hook({} as never);

    if (refusal) return fail('email_in_use', refusal.reason);
  }

  return null;
}
