// A failure returned through a generic wrapper: inside it the value is a
// type parameter, so the pairing reports it rather than reading nothing.
import { fail, type AuthResult } from '../../../../src/shared/errors';

function locked<T>(run: () => T): T {
  return run();
}

function parse(input: string): AuthResult<string> {
  return input ? { ok: true, value: input } : fail('invalid_email', 'fixture_generic_wrapper');
}

export function signIn(input: string): AuthResult<string> {
  const parsed = locked(() => parse(input));

  return parsed.ok ? parsed : fail('forbidden', parsed.reason);
}
