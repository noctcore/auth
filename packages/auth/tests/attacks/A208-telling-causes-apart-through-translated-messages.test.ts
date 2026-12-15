// A208: telling the causes of a refusal apart through its translated message.
//
// An attacker who cannot read the internal reason of a refusal reads the
// message the app shows instead: if an unknown address, a wrong password and
// a locked account got different messages (because the app keyed its
// translations on something finer than the public code, or because a flow
// returned a code the catalogue does not hold and the app fell back to
// printing it), the message would name the account state the code hides.
//
// Stopped by: shared/result-codes.ts (`AuthErrorCode` is the catalogue's
//   keys, so no flow can return an uncatalogued code; `ResultMessages` is
//   keyed by code, never by reason, so the causes one code stands for share
//   one message; `messageFor` answers `internal` for any other string, never
//   the string itself), shared/errors.ts.
// Learn: Enumeration (/auth/learn/enumeration/)
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, expectTypeOf, it } from 'vitest';

import {
  DEFAULT_RESULT_MESSAGES,
  messageFor,
  RESULT_CODES,
  toPublicError,
  type AuthErrorCode,
  type DevicePollError,
  type ResultMessages,
} from '../../src';
import type { PurposeWorld } from './purpose-world';
import { EMAIL, meta, PASSWORD, registered, settled, setup } from './support';
import type { MembershipApp } from '../membership/setup';
import { hasLocalFilesAndSockets } from '../runtimes/runtime';

const SRC = fileURLToPath(new URL('../../src/', import.meta.url));

// The flow result types, walked ------------------------------------------------

type AnyFunction = (...args: never[]) => unknown;
type Depth = readonly unknown[];

/** The `code` of every refusal a value can answer, through nested flow namespaces. */
type CodesOf<T, D extends Depth = []> = D['length'] extends 4
  ? never
  : T extends AnyFunction
    ? Awaited<ReturnType<T>> extends infer R
      ? R extends { readonly ok: false; readonly code: infer C }
        ? C
        : never
      : never
    : T extends object
      ? { [K in Exclude<keyof T, 'context'>]: CodesOf<T[K], [...D, 1]> }[Exclude<
          keyof T,
          'context'
        >]
      : never;

/** The `error` of every refusal a value can answer: the device-code poll's protocol codes. */
type PollErrorsOf<T, D extends Depth = []> = D['length'] extends 4
  ? never
  : T extends AnyFunction
    ? Awaited<ReturnType<T>> extends infer R
      ? R extends { readonly ok: false; readonly error: infer E }
        ? E
        : never
      : never
    : T extends object
      ? {
          [K in Exclude<keyof T, 'context'>]: PollErrorsOf<T[K], [...D, 1]>;
        }[Exclude<keyof T, 'context'>]
      : never;

/** An app with every plugin: the core flows and each plugin's namespace. */
type EveryFlow = PurposeWorld['app'] & { membership: MembershipApp['auth']['membership'] };

type Returned = CodesOf<EveryFlow>;

// The source, read ------------------------------------------------------------

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);

    if (entry.isDirectory()) return entry.name === 'testing' ? [] : sources(path);

    return entry.name.endsWith('.ts') ? [readFileSync(path, 'utf8')] : [];
  });
}

/**
 * Each `fail('code', 'reason')`, `refuse('reason', 'code')` and plugin
 * `refused(runtime, ['event.type',] 'code', 'reason')` with literal arguments.
 */
function literalFailures(): { code: string; reason: string | undefined }[] {
  const text = sources(SRC).join('\n');

  const fails = [...text.matchAll(/\bfail\(\s*'([a-z_]+)'(?:,\s*'([a-z_.]+)')?/gu)].map(
    ([, code = '', reason]) => ({ code, reason }),
  );

  const refusals = [...text.matchAll(/\brefuse\(\s*'([a-z_.]+)',\s*'([a-z_]+)'/gu)].map(
    ([, reason, code = '']) => ({ code, reason }),
  );

  const plugins = [
    ...text.matchAll(
      /\brefused\(\s*\w+,\s*(?:'[a-z_]+\.[a-z_.]+',\s*)?'([a-z_]+)'(?:,\s*'([a-z_.]+)')?/gu,
    ),
  ].map(([, code = '', reason]) => ({ code, reason }));

  return [...fails, ...refusals, ...plugins];
}

describe('A208: telling the causes of a refusal apart through its translated message', () => {
  it('holds every code a flow can return, by the flow result types', () => {
    // A plugin or flow that returned a code of its own type would add it here.
    expectTypeOf<Exclude<Returned, AuthErrorCode>>().toEqualTypeOf<never>();
    expectTypeOf<Exclude<PollErrorsOf<EveryFlow>, DevicePollError>>().toEqualTypeOf<never>();
    // The walk reaches the core flows and the plugins' namespaces.
    expectTypeOf<'invalid_credentials'>().toMatchTypeOf<Returned>();
    expectTypeOf<'oauth_failed'>().toMatchTypeOf<Returned>();
    expectTypeOf<'last_admin'>().toMatchTypeOf<Returned>();
    expectTypeOf<'expired_token'>().toMatchTypeOf<PollErrorsOf<EveryFlow>>();
  });

  it.skipIf(!hasLocalFilesAndSockets)(
    'holds every code the source refuses with, and every catalogued code is one the source uses',
    () => {
      const failures = literalFailures();
      const catalogued = new Set<string>(Object.keys(RESULT_CODES));

      const text = sources(SRC)
        .filter((file) => !file.includes('export const RESULT_CODES'))
        .join('\n');

      expect(failures.length).toBeGreaterThan(150);

      expect([...new Set(failures.map((f) => f.code))].filter((c) => !catalogued.has(c))).toEqual(
        [],
      );

      expect([...catalogued].filter((code) => !text.includes(`'${code}'`))).toEqual([]);
    },
  );

  it.skipIf(!hasLocalFilesAndSockets)(
    'gives no audit reason a message key: the keys are the codes and internal',
    () => {
      // A few reasons are spelled like another code (`oauth_link_required`
      // with the reason `email_in_use`); those keys belong to the code, and
      // the reason itself never crosses the wire.
      const keys = new Set(Object.keys(DEFAULT_RESULT_MESSAGES));

      const reasons = literalFailures()
        .filter((f) => f.reason !== undefined && !Object.hasOwn(RESULT_CODES, f.reason))
        .map((f) => f.reason ?? '');

      expect(reasons.length).toBeGreaterThan(50);
      expect([...new Set(reasons)].filter((reason) => keys.has(reason))).toEqual([]);
      expectTypeOf<keyof ResultMessages>().toEqualTypeOf<AuthErrorCode | 'internal'>();
    },
  );

  it('shows an unknown address, a wrong password, a malformed address and a locked account one message', async () => {
    const { auth } = await registered();

    await auth.register({ email: 'grace@example.com', password: PASSWORD, meta: meta() });
    await settled();

    for (let i = 0; i < 11; i++)
      await auth.login({ email: EMAIL, password: 'wrong passphrase!', meta: meta(`192.0.2.${i}`) });

    const answers = await Promise.all([
      auth.login({ email: 'nobody@example.com', password: PASSWORD, meta: meta() }),
      auth.login({ email: 'nope', password: PASSWORD, meta: meta() }),
      auth.login({ email: EMAIL, password: PASSWORD, meta: meta('198.51.100.20') }),
      auth.login({
        email: 'grace@example.com',
        password: 'wrong passphrase!',
        meta: meta('198.51.100.21'),
      }),
    ]);

    const pl = Object.fromEntries(
      Object.keys(DEFAULT_RESULT_MESSAGES).map((code) => [code, `pl ${code}`]),
    ) as unknown as ResultMessages;

    const reasons = answers.map((a) => (a.ok ? 'ok' : a.reason));
    const shown = answers.map((a) => (a.ok ? 'ok' : messageFor(toPublicError(a).code)));

    const translated = answers.map((a) =>
      a.ok ? 'ok' : messageFor(toPublicError(a).code, { locale: 'pl', messages: { pl } }),
    );

    // Four different causes inside, so the test does exercise four.
    expect(new Set(reasons).size).toBe(4);
    expect(new Set(shown)).toEqual(new Set([RESULT_CODES.invalid_credentials.message]));
    expect(new Set(translated)).toEqual(new Set(['pl invalid_credentials']));
  });

  it('shows the internal message for a reason passed where a code belongs, never the reason', async () => {
    const { auth } = setup();

    const refused = await auth.login({
      email: 'nobody@example.com',
      password: PASSWORD,
      meta: meta(),
    });

    expect(!refused.ok && refused.reason).toBe('unknown_user');

    const reason = refused.ok ? '' : refused.reason;

    expect(messageFor(reason as AuthErrorCode)).toBe(DEFAULT_RESULT_MESSAGES.internal);
    expect(messageFor(reason as AuthErrorCode)).not.toContain(reason);
  });

  it('keeps the default message of every enumeration-safe code free of account state', () => {
    const naming =
      /\b(?:locked|exists?|no account|not found|unknown|wrong password|registered)\b/iu;

    const safe = (Object.keys(RESULT_CODES) as AuthErrorCode[]).filter(
      (code) => RESULT_CODES[code].enumerationSafe,
    );

    expect(safe).toEqual(
      expect.arrayContaining(['invalid_credentials', 'invalid_token', 'oauth_failed']),
    );

    expect(safe.filter((code) => naming.test(RESULT_CODES[code].message))).toEqual([]);
  });
});
