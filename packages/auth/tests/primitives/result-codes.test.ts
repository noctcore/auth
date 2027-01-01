// The result code catalogue, `messageFor` and the mail event catalogue
// (`@noctcore/auth/messages`): every entry complete, the flows it names real,
// the messages resolved by locale with the English defaults behind them, and
// the subpath small enough for a browser bundle with no server modules.
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, expectTypeOf, it } from 'vitest';

import * as rootEntry from '../../src/index';
import * as messagesEntry from '../../src/messages';
import {
  DEFAULT_RESULT_MESSAGES,
  DEVICE_POLL_ERRORS,
  INTERNAL_CODE,
  MAIL_EVENTS,
  messageFor,
  RESULT_CODES,
  type AuthErrorCode,
  type AuthMailEvent,
  type MailEventType,
  type MailTemplates,
  type ResultMessages,
} from '../../src';
import { purposeWorld } from '../attacks/purpose-world';
import { membershipApp } from '../membership/setup';
import { hasLocalFilesAndSockets } from '../runtimes/runtime';
import { PACKAGE_DIR } from '../attacks/package-dir';

const PKG_DIR = PACKAGE_DIR;
const PACKAGE_JSON = join(PKG_DIR, 'package.json');
const SRC_ENTRY = join(PKG_DIR, 'src', 'messages.ts');

/**
 * Minified ESM byte budget for `@noctcore/auth/messages`: text, mostly.
 * Raised from 16 384 to 17 408 for the pending actions (`action_required`,
 * `password_unchanged`): 16 379 bytes before them, 16 904 after.
 */
const MAX_MINIFIED_BYTES = 17_408;

const SERVER_INPUT_PATTERN =
  /(?:^|\/)(?:crypto|session|flows|core|http|throttle|tokens|plugins|testing|password|create-auth)(?:\.|\/|$)/u;

const codes = Object.keys(RESULT_CODES) as AuthErrorCode[];

/** Every field name of a mail event type, across its variants. */
type FieldsOf<T> = T extends unknown ? Exclude<keyof T, 'type'> : never;
type Listed<T extends MailEventType> = (typeof MAIL_EVENTS)[T]['fields'][number] extends infer F
  ? F extends `${infer Name}?`
    ? Name
    : F
  : never;
/** The mail event types whose catalogue entry misses one of the event's fields. */
type MissingFields = {
  [T in MailEventType]: Exclude<
    FieldsOf<Extract<AuthMailEvent, { type: T }>>,
    Listed<T>
  > extends never
    ? never
    : T;
}[MailEventType];

describe('the result code catalogue', () => {
  it('gives every code a meaning, at least one flow and an end-user message', () => {
    for (const code of codes) {
      const entry = RESULT_CODES[code];

      expect(entry.meaning.length, code).toBeGreaterThan(10);
      expect(entry.flows.length, code).toBeGreaterThan(0);
      expect(entry.message, code).toMatch(/^[A-Z].*\.$/u);
      expect([true, false], code).toContain(entry.enumerationSafe);
      expect(entry.message, code).not.toContain(code);
    }
  });

  it('names only flows that exist on an app with every plugin', async () => {
    const { app: auth } = await purposeWorld();
    const { auth: withMembership } = membershipApp();

    const named = new Set(
      codes.flatMap((code) =>
        RESULT_CODES[code].flows.filter((flow) => /^[a-zA-Z]+(?:\.[a-zA-Z]+)?$/u.test(flow)),
      ),
    );

    const resolve = (path: string): unknown =>
      path
        .split('.')
        .reduce<unknown>(
          (at, key) => (at as Record<string, unknown> | undefined)?.[key],
          path.startsWith('membership.') ? withMembership : auth,
        );

    expect([...named].filter((flow) => typeof resolve(flow) !== 'function')).toEqual([]);
    expect(named.size).toBeGreaterThan(40);
  });

  it('keys the default messages by code, plus internal, and nothing else', () => {
    expect(Object.keys(DEFAULT_RESULT_MESSAGES).sort()).toEqual([...codes, INTERNAL_CODE].sort());

    for (const code of codes)
      expect(DEFAULT_RESULT_MESSAGES[code]).toBe(RESULT_CODES[code].message);

    expect(Object.isFrozen(DEFAULT_RESULT_MESSAGES)).toBe(true);
    expect(Object.isFrozen(RESULT_CODES)).toBe(true);
  });

  it('types an app map so a missing code fails the build', () => {
    const { invalid_credentials: _dropped, ...partial } = DEFAULT_RESULT_MESSAGES;

    expectTypeOf(partial).not.toMatchTypeOf<ResultMessages>();
    expectTypeOf(DEFAULT_RESULT_MESSAGES).toMatchTypeOf<ResultMessages>();
    expectTypeOf<keyof ResultMessages>().toEqualTypeOf<AuthErrorCode | 'internal'>();
  });

  it('lists the device-code poll errors with a line for the CLI', () => {
    expect(Object.keys(DEVICE_POLL_ERRORS).sort()).toEqual([
      'access_denied',
      'authorization_pending',
      'expired_token',
      'slow_down',
    ]);
  });
});

describe('messageFor', () => {
  const pl = Object.fromEntries(
    [...codes, INTERNAL_CODE].map((code) => [code, `pl:${code}`]),
  ) as unknown as ResultMessages;

  it('answers the English default without options', () => {
    expect(messageFor('rate_limited')).toBe(RESULT_CODES.rate_limited.message);
    expect(messageFor('internal')).toBe(DEFAULT_RESULT_MESSAGES.internal);
  });

  it('answers the app map for the locale, then for its language, then English', () => {
    const messages = { pl };

    expect(messageFor('invalid_token', { locale: 'pl', messages })).toBe('pl:invalid_token');
    expect(messageFor('invalid_token', { locale: 'pl-PL', messages })).toBe('pl:invalid_token');
    expect(messageFor('invalid_token', { locale: 'pl_PL', messages })).toBe('pl:invalid_token');

    expect(messageFor('invalid_token', { locale: 'de', messages })).toBe(
      RESULT_CODES.invalid_token.message,
    );

    expect(messageFor('invalid_token', { messages })).toBe(RESULT_CODES.invalid_token.message);
    expect(messageFor('invalid_token', { locale: 'pl' })).toBe(RESULT_CODES.invalid_token.message);
  });

  it('prefers the exact locale over its language', () => {
    const ptBr = { ...pl, invalid_token: 'pt-BR' } satisfies ResultMessages;
    const pt = { ...pl, invalid_token: 'pt' } satisfies ResultMessages;

    expect(messageFor('invalid_token', { locale: 'pt-BR', messages: { pt, 'pt-BR': ptBr } })).toBe(
      'pt-BR',
    );

    expect(messageFor('invalid_token', { locale: 'pt-PT', messages: { pt, 'pt-BR': ptBr } })).toBe(
      'pt',
    );
  });

  it('matches the locale and its language whatever their case, as BCP 47 tags are', () => {
    const ptBr = { ...pl, invalid_token: 'pt-BR' } satisfies ResultMessages;
    const messages = { PL: pl, 'pt-BR': ptBr };

    expect(messageFor('invalid_token', { locale: 'pt-br', messages })).toBe('pt-BR');
    expect(messageFor('invalid_token', { locale: 'PT-BR', messages })).toBe('pt-BR');
    expect(messageFor('invalid_token', { locale: 'pl', messages })).toBe('pl:invalid_token');
    expect(messageFor('invalid_token', { locale: 'pl-pl', messages })).toBe('pl:invalid_token');

    expect(messageFor('invalid_token', { locale: 'TOSTRING', messages })).toBe(
      RESULT_CODES.invalid_token.message,
    );
  });

  it('falls back to the English message when a map built at run time lacks the code', () => {
    const { invalid_token: _dropped, ...partial } = pl;
    const messages = { pl: partial as ResultMessages };

    expect(messageFor('invalid_token', { locale: 'pl', messages })).toBe(
      RESULT_CODES.invalid_token.message,
    );
  });

  it('answers the internal message for a string that is not a code, never the string', () => {
    const notCodes = ['wrong_password', 'unknown_user', 'toString', '__proto__', 'constructor', ''];

    for (const value of notCodes) {
      expect(messageFor(value as AuthErrorCode)).toBe(DEFAULT_RESULT_MESSAGES.internal);

      expect(messageFor(value as AuthErrorCode, { locale: 'pl', messages: { pl } })).toBe(
        'pl:internal',
      );
    }
  });

  it('ignores a locale that only an inherited property would match', () => {
    expect(messageFor('invalid_token', { locale: 'toString', messages: { pl } })).toBe(
      RESULT_CODES.invalid_token.message,
    );
  });
});

describe('the mail event catalogue', () => {
  it('has an entry for every mail event type, with every field the event carries', () => {
    expectTypeOf<MissingFields>().toEqualTypeOf<never>();
    expectTypeOf(MAIL_EVENTS).toMatchTypeOf<MailTemplates>();
    expect(Object.keys(MAIL_EVENTS)).toHaveLength(17);
  });

  it('uses only listed fields as placeholders, and lists to and dedupeKey on every event', () => {
    for (const [type, entry] of Object.entries(MAIL_EVENTS)) {
      const fields = new Set(entry.fields.map((f: string) => f.replace(/\?$/u, '')));

      const placeholders = [...`${entry.subject}\n${entry.body}`.matchAll(/\{(\w+)\}/gu)].map(
        ([, name]) => name ?? '',
      );

      expect(
        placeholders.filter((name) => !fields.has(name)),
        type,
      ).toEqual([]);

      expect(fields.has('to') && fields.has('dedupeKey'), type).toBe(true);
      expect(entry.sentWhen.length, type).toBeGreaterThan(10);
    }
  });
});

describe('@noctcore/auth/messages subpath', () => {
  it('re-exports the same runtime symbols as the root entry', () => {
    expect(messagesEntry.RESULT_CODES).toBe(rootEntry.RESULT_CODES);
    expect(messagesEntry.messageFor).toBe(rootEntry.messageFor);
    expect(messagesEntry.MAIL_EVENTS).toBe(rootEntry.MAIL_EVENTS);
    expect(messagesEntry.DEFAULT_RESULT_MESSAGES).toBe(rootEntry.DEFAULT_RESULT_MESSAGES);
    expect(messagesEntry.DEVICE_POLL_ERRORS).toBe(rootEntry.DEVICE_POLL_ERRORS);
  });

  it.skipIf(!hasLocalFilesAndSockets)(
    'declares ESM, CJS and type entry points in package.json',
    () => {
      const manifest = JSON.parse(readFileSync(PACKAGE_JSON, 'utf8')) as {
        exports?: Record<string, unknown>;
      };

      expect(manifest.exports?.['./messages']).toEqual({
        import: { types: './dist/messages.d.ts', default: './dist/messages.js' },
        require: { types: './dist/messages.d.cts', default: './dist/messages.cjs' },
      });
    },
  );

  it.skipIf(!hasLocalFilesAndSockets || !existsSync(SRC_ENTRY))(
    'bundles for a browser under the byte budget with no Node or server imports',
    async () => {
      const { build } = await import('esbuild');

      const result = await build({
        entryPoints: [SRC_ENTRY],
        absWorkingDir: PKG_DIR,
        bundle: true,
        write: false,
        minify: true,
        format: 'esm',
        platform: 'browser',
        target: 'es2022',
        metafile: true,
        logLevel: 'silent',
      });

      const inputs = Object.keys(result.metafile.inputs).map((p) => p.replaceAll('\\', '/'));
      const output = result.outputFiles[0];

      expect(inputs.filter((id) => SERVER_INPUT_PATTERN.test(id))).toEqual([]);
      expect(output?.text).not.toContain('node:');
      expect(output?.contents.byteLength).toBeLessThanOrEqual(MAX_MINIFIED_BYTES);
    },
  );
});
