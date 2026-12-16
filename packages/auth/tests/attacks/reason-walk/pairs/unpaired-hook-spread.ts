// Hooks registered through a spread of a value that is not an object
// literal written in place: the walk cannot list what it registers, so it
// reports the spread.
import { refuse, type HookInput } from '../../../../src/core/hooks';
import type { AuthUser } from '../../../../src/ports/stores';

const shared = { beforeEmailChange: () => refuse('fixture_hook_spread', 'forbidden') };

export const spread: HookInput<AuthUser, unknown> = { ...shared };
