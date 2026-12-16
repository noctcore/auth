// An audit event written as a literal: its `reason` lands in the audit row.
import type { AuthEvent } from '../../../src/ports/audit';

export function auditEvent(emit: (event: AuthEvent) => void): void {
  emit({ type: 'login.failure', reason: 'invalid_credentials' });
}
