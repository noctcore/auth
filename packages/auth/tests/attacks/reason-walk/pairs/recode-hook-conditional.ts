// A hook registered through a spread of `a ? { ... } : {}` written in
// place: each branch's hooks are registered, so the flow calling that list
// pairs their refusals.
import { refuse, type HookInput, type HookLists } from '../../../../src/core/hooks';
import type { AuthUser } from '../../../../src/ports/stores';
import { fail, type AuthFailure } from '../../../../src/shared/errors';

export function hooks(enabled: boolean): HookInput<AuthUser, unknown> {
  return {
    ...(enabled
      ? { beforeSensitiveAction: () => refuse('fixture_hook_conditional', 'forbidden') }
      : {}),
  };
}

export async function act(hooks: HookLists<AuthUser, unknown>): Promise<AuthFailure | null> {
  for (const hook of hooks.beforeSensitiveAction) {
    const refusal = await hook({} as never);

    if (refusal) return fail('fresh_auth_required', refusal.reason);
  }

  return null;
}
