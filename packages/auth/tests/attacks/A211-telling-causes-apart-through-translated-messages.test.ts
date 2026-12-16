// A211: telling the causes of a refusal apart through its translated message.
//
// An attacker who cannot read the internal reason of a refusal reads the
// message the app shows instead: if an unknown address, a wrong password and
// a locked account got different messages (because the app keyed its
// translations on something finer than the public code, or because a flow
// returned a code the catalogue does not hold and the app fell back to
// printing it), the message would name the account state the code hides.
//
// The same holds when an app passes a failure's audit `reason` to
// `messageFor` by mistake: no reason the library writes is spelled like a
// code, so every reason answers the `internal` message. A reason spelled like
// a code would answer that code's message: `password_not_set` behind login's
// `invalid_credentials` would tell a social-only account from an unknown one.
//
// Stopped by: shared/result-codes.ts (`AuthErrorCode` is the catalogue's
//   keys, so no flow can return an uncatalogued code; `ResultMessages` is
//   keyed by code, never by reason, so the causes one code stands for share
//   one message; `messageFor` answers `internal` for any other string, never
//   the string itself), shared/errors.ts (`externalReason` keeps a
//   provider's reason only when it is not spelled like a code), and the
//   reasons themselves, spelled apart from every code (checked from the
//   source types of the package and the tRPC, NestJS and Next.js adapters
//   by audit-reasons.ts: it follows the reasons in fail and refuse calls
//   and in object literals written, returned, passed or cast where a
//   failure, a hook refusal or an audit event is expected, and fails on any
//   of those it cannot resolve; it does not follow a value that reaches
//   those types from a type without `reason` (a cast from `object`, a record
//   or a narrower type), unless that value is such an object literal, nor a
//   reason changed after the object is built).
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
import { externalReason } from '../../src/shared/errors';
import type { PurposeWorld } from './purpose-world';
import { EMAIL, meta, PASSWORD, registered, settled, setup } from './support';
import type { MembershipApp } from '../membership/setup';
import { hasLocalFilesAndSockets } from '../runtimes/runtime';

const SRC = fileURLToPath(new URL('../../src/', import.meta.url));
const HERE = fileURLToPath(new URL('.', import.meta.url));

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
 * The code of each `fail('code', ...)`, `refuse(..., 'code')` and plugin
 * `refused(runtime, ['event.type',] 'code', ...)` written as a literal. The
 * reasons are walked from the types instead (audit-reasons.ts).
 */
function literalCodes(): string[] {
  const text = sources(SRC).join('\n');

  return [
    ...[...text.matchAll(/\bfail\(\s*'([a-z_]+)'/gu)].map(([, code = '']) => code),
    ...[...text.matchAll(/\brefuse\(\s*'[a-z_.]+',\s*'([a-z_]+)'/gu)].map(([, code = '']) => code),
    ...[...text.matchAll(/\brefused\(\s*\w+,\s*(?:'[a-z_]+\.[a-z_.]+',\s*)?'([a-z_]+)'/gu)].map(
      ([, code = '']) => code,
    ),
  ];
}

describe('A211: telling the causes of a refusal apart through its translated message', () => {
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
      const codes = literalCodes();
      const catalogued = new Set<string>(Object.keys(RESULT_CODES));

      const text = sources(SRC)
        .filter((file) => !file.includes('export const RESULT_CODES'))
        .join('\n');

      expect(codes.length).toBeGreaterThan(150);
      expect([...new Set(codes)].filter((c) => !catalogued.has(c))).toEqual([]);

      expect([...catalogued].filter((code) => !text.includes(`'${code}'`))).toEqual([]);
    },
  );

  it.skipIf(!hasLocalFilesAndSockets)(
    'spells no audit reason the walk follows like a code, so each one answers internal',
    { timeout: 60_000 },
    async () => {
      // Loads the TypeScript compiler, so only where the files are readable.
      const { auditReasons, literalOf, matches, shapeOf } = await import('./audit-reasons');
      const keys = Object.keys(DEFAULT_RESULT_MESSAGES);
      const FIXTURES = 'tests/attacks/reason-walk/';

      const fixtures = readdirSync(join(HERE, 'reason-walk'))
        .filter((name) => name.endsWith('.ts'))
        .sort();

      const walk = auditReasons(fixtures.map((name) => join(HERE, 'reason-walk', name)));
      const inFixture = (at: string) => at.startsWith(FIXTURES);
      const patterns = walk.patterns.filter((pattern) => !inFixture(pattern.at));
      const unresolved = walk.unresolved.filter((at) => !inFixture(at));
      const { sinks } = walk;

      // The walk's own self-test: each fixture writes a reason spelled like a
      // code in a shape the walk once skipped (a union or promise return, a
      // spread, an untyped const, a callback, an audit event). The walk must
      // flag every one, as a collision or as a reason it cannot follow.
      const flagged = new Set(
        [
          ...walk.unresolved,
          ...walk.patterns
            .filter((pattern) => keys.some((key) => matches(pattern, key)))
            .map((pattern) => pattern.at),
        ]
          .filter(inFixture)
          .map((at) => at.slice(FIXTURES.length).replace(/:.*$/u, '')),
      );

      expect(fixtures.length).toBeGreaterThan(8);
      expect(fixtures.filter((name) => !flagged.has(name))).toEqual([]);

      // Every reason was followed to its literals or its pattern.
      expect(unresolved).toEqual([]);
      expect(sinks).toBeGreaterThan(170);
      expect(patterns.length).toBeGreaterThan(300);

      // The walk reaches computed reasons: login's cause, the email verdict,
      // a refused helper's argument, a template; an audit event's reason (the
      // device-code poll's), and the tRPC adapter's.
      const shapes = new Set(patterns.map(shapeOf));

      for (const reason of [
        'no_password',
        'email_malformed',
        'email_non_ascii',
        'email_not_verified',
        'email_taken',
        'rate_limited:login',
        'second_factor_required:*',
        'approving_session_ended',
        'sessions_*',
        'rate_limited:trpc:*',
      ])
        expect(shapes, reason).toContain(reason);

      const colliding = patterns
        .filter((pattern) => keys.some((key) => matches(pattern, key)))
        .map((pattern) => `${shapeOf(pattern)} at ${pattern.at}`);

      expect(colliding).toEqual([]);

      const literals = patterns.flatMap((pattern) => literalOf(pattern) ?? []);
      const answered = new Set(literals.map((reason) => messageFor(reason as AuthErrorCode)));

      expect(literals.length).toBeGreaterThan(200);
      expect(answered).toEqual(new Set([DEFAULT_RESULT_MESSAGES.internal]));

      expectTypeOf<keyof ResultMessages>().toEqualTypeOf<AuthErrorCode | 'internal'>();
    },
  );

  it('keeps a provider reason spelled like a code out of the audit trail', () => {
    expect(externalReason('id_token_expired', 'exchange_failed')).toBe('id_token_expired');
    expect(externalReason('password_not_set', 'exchange_failed')).toBe('exchange_failed');
    expect(externalReason('internal', 'exchange_failed')).toBe('exchange_failed');
    expect(externalReason('toString', 'exchange_failed')).toBe('toString');
  });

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
    expect(reasons).toContain('email_malformed');

    // Passed to `messageFor` by mistake, each reason answers `internal`.
    expect(new Set(reasons.map((r) => messageFor(r as AuthErrorCode)))).toEqual(
      new Set([DEFAULT_RESULT_MESSAGES.internal]),
    );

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
