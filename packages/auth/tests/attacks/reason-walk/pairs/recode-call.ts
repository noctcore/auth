// A failure a helper returns, re-coded by its caller: the reason is paired
// with the helper's code and with the caller's.
import { fail, type AuthResult } from '../../../../src/shared/errors';

function parse(input: string): AuthResult<string> {
  return input ? { ok: true, value: input } : fail('invalid_email', 'fixture_recode_call');
}

export function signIn(input: string): AuthResult<string> {
  const parsed = parse(input);

  return parsed.ok ? parsed : fail('invalid_credentials', parsed.reason);
}
