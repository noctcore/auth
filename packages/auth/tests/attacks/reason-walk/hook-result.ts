// A refusal written as a literal where a hook's `HookResult` is expected.
import type { HookResult } from '../../../src/core/hooks';

export const hookResult = (): HookResult => ({
  refuse: true,
  code: 'forbidden',
  reason: 'invalid_credentials',
});
