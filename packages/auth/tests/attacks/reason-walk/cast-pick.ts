// An audit event literal cast to a `Pick` without `reason`, then to
// `AuthEvent`: the middle type hides the literal's `reason`.
import type { AuthEvent } from '../../../src/ports/audit';

export function castPick(): AuthEvent {
  return { type: 'login.failure', reason: 'invalid_credentials' } as Pick<
    AuthEvent,
    'type'
  > as AuthEvent;
}
