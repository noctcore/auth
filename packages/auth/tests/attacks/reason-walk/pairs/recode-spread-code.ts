// A failure copied with a spread and given another code: the reason is
// paired with the code it is written with and with the code laid over it.
import { fail, type AuthResult } from '../../../../src/shared/errors';

function parse(input: string): AuthResult<string> {
  return input ? { ok: true, value: input } : fail('invalid_email', 'fixture_spread_code');
}

export function signIn(input: string): AuthResult<string> {
  const parsed = parse(input);

  return parsed.ok ? parsed : { ...parsed, code: 'forbidden' };
}
