// A failure literal that spreads a record: its keys are not listed in its
// type, so one of them can be `reason` and replace the one written before it.
import type { AuthFailure } from '../../../src/shared/errors';

export function recordSpread(extra: Record<string, string>): AuthFailure {
  return { ok: false, code: 'forbidden', reason: 'denied_by_fixture', ...extra };
}
