// A failure read through an interface, written by the class that implements it.
import { fail, ok, type AuthResult } from '../../../../src/shared/errors';

interface Checks {
  check(value: string): AuthResult<void>;
}

export class Checker implements Checks {
  check(value: string): AuthResult<void> {
    return value ? ok() : fail('invalid_token', 'fixture_interface');
  }
}

export function guarded(checks: Checks, value: string): AuthResult<void> {
  const checked = checks.check(value);

  return checked.ok ? checked : fail('forbidden', checked.reason);
}
