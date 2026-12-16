// A failure copied with a spread and given another code in an untyped
// `const`, where no failure is expected, and only then returned: the reason
// is paired with the code it is written with and with the code laid over it.
import { fail, type AuthResult } from '../../../../src/shared/errors';

function parse(input: string): AuthResult<string> {
  return input ? { ok: true, value: input } : fail('invalid_email', 'fixture_spread_held');
}

export function signIn(input: string): AuthResult<string> {
  const parsed = parse(input);

  if (parsed.ok) return parsed;

  const recoded = { ...parsed, code: 'forbidden' as const };

  return recoded;
}
