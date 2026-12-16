// A failure returned through an async generic wrapper: inside it the value is
// `Promise<T>` (or `Awaited<T>`), so the pairing reports it rather than
// reading nothing.
import { fail, type AuthResult } from '../../../../src/shared/errors';

async function locked<T>(run: () => Promise<T>): Promise<T> {
  return run();
}

async function parse(input: string): Promise<AuthResult<string>> {
  return input
    ? { ok: true, value: input }
    : fail('invalid_email', 'fixture_generic_async_wrapper');
}

export async function signIn(input: string): Promise<AuthResult<string>> {
  const parsed = await locked(() => parse(input));

  return parsed.ok ? parsed : fail('forbidden', parsed.reason);
}
