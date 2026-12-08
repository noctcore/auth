// Every per-IP counter keys on `throttle.ipKey(meta.ip)`, never on the address
// as written: a door that keyed on the raw text would give each spelling of
// an address, and each address of an IPv6 /64, a budget of its own (A179).
//
// This reads every source file of the core and the adapters and fails on a
// read of the request IP from a `meta` object that is not passed straight to
// `ipKey(...)` and is not one of the reads listed below, which keep the full
// address on purpose (a record shown to people, the captcha check) or hand
// it to the throttle, which keys it itself. It catches `meta.ip`, `meta?.ip`,
// `meta['ip']` and `meta["ip"]` behind any receiver (`input.meta.ip`), and
// `ip` destructured from a meta object (`const { ip } = meta`,
// `{ meta: { ip } } = input`, a parameter typed `RequestMeta`).
// `rateLimitIpKey(...)`, which ignores the app's `throttle.ipv6Prefix`, is
// allowed only as the auth-trpc stand-in fallback; in the core a call to it
// outside the throttle fails. It reads text, not types: the IP read through
// a renamed copy of `meta` (`const m = meta; m.ip`) is not seen.
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { describe, expect, it } from 'vitest';

const PACKAGES = join(import.meta.dirname, '..', '..', '..');
const SOURCES = ['auth/src', 'auth-trpc/src', 'auth-nestjs/src', 'auth-nextjs/src'];

/** The one file allowed to key with `rateLimitIpKey` (a stand-in throttle with no `ipKey`). */
const FALLBACK = 'auth-trpc/src/middlewares.ts';

/** The files that may call `rateLimitIpKey` at all: the throttle, and the fallback. */
const KEY_CALLERS = ['auth/src/throttle/throttle.ts', FALLBACK];

/** The reads that are not counter keys, as file and line text. */
const KEPT: readonly (readonly [string, RegExp])[] = [
  // The captcha provider checks the address its widget saw.
  ['auth/src/core/auth-core.ts', /captcha\.verify\(token, \{ ip: meta\.ip, door \}\)/u],
  // The device login record and its location, shown to the approving user.
  ['auth/src/plugins/device-code/start.ts', /^\s*ip: meta\.ip,$/u],
  ['auth/src/plugins/device-code/start.ts', /locate\(r, meta\.ip\)/u],
  ['auth/src/plugins/device-code/runtime.ts', /sameAddress: sameIp\(login\.ip, meta\.ip\)/u],
  // Mail and reset job metadata, and the session record.
  ['auth/src/ports/mail.ts', /\{ ip: meta\.ip \} : \{ ip: meta\.ip, userAgent/u],
  ['auth/src/flows/password-reset-request.ts', /^\s*ip: meta\.ip,$/u],
  ['auth/src/session/session-manager.ts', /^\s*ip: input\.meta\.ip,$/u],
  // The lockout keys the address itself (`Throttle.gateLogin`, `loginSucceeded`).
  ['auth/src/flows/login.ts', /core\.throttle\.(gateLogin|loginSucceeded)\(account, meta\.ip,/u],
  [
    'auth/src/flows/password-change.ts',
    /core\.throttle\.(gateLogin|loginSucceeded)\(account, meta\.ip,/u,
  ],
];

/** `meta.ip`, `meta?.ip`, `meta['ip']`, `meta?.["ip"]`, behind any receiver. */
const MEMBER = /\bmeta\s*(?:\?\.|\.)\s*ip\b|\bmeta\s*(?:\?\.)?\s*\[\s*(['"`])ip\1\s*\]/gu;

/**
 * `ip` destructured from a meta object, from a `meta` key of a destructuring
 * pattern (one that ends in `= value` or a type annotation, not an object
 * literal), or from a `RequestMeta` parameter.
 */
const DESTRUCTURED = [
  /\{[^{}]*\bip\b[^{}]*\}\s*=\s*[\w.?]*\bmeta\b/gu,
  /\bmeta\s*:\s*\{[^{}]*\bip\b[^{}]*\}[^{}=;]*\}\s*(?:=(?![=>])|:\s*[A-Z])/gu,
  /\{[^{}]*\bip\b[^{}]*\}\s*:\s*RequestMeta\b/gu,
];

/** A call of `rateLimitIpKey`, not its declaration. */
const KEY_CALL = /(?<!function\s)\brateLimitIpKey\s*\(/gu;

/** Blanks comments, keeping every offset and line break where it was. */
function withoutComments(text: string): string {
  return text.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/gu, (comment) =>
    comment.replace(/[^\n]/gu, ' '),
  );
}

/** Blanks every read passed straight to a key function, so it is not counted as a raw read. */
function withoutKeyed(text: string, file: string): string {
  const keyers = file === FALLBACK ? '(?:ipKey|rateLimitIpKey)' : 'ipKey';
  const keyed = new RegExp(`\\b${keyers}\\(\\s*[\\w.?]*meta\\s*(?:\\?\\.|\\.)\\s*ip\\s*\\)`, 'gu');

  return text.replace(keyed, (call) => ' '.repeat(call.length));
}

interface Read {
  readonly file: string;
  readonly line: number;
  readonly text: string;
}

/** Every unkeyed read of a request IP in one file's source. */
export function rawReads(file: string, source: string): Read[] {
  const code = withoutComments(source);
  const lines = source.split('\n');

  const at = (offset: number): Read => {
    const line = code.slice(0, offset).split('\n').length;

    return { file, line, text: lines[line - 1] ?? '' };
  };

  const unkeyed = withoutKeyed(code, file);

  const offsets = [MEMBER, ...DESTRUCTURED].flatMap((pattern) =>
    [...unkeyed.matchAll(pattern)].map((match) => match.index),
  );

  return [...new Set(offsets)].sort((a, b) => a - b).map(at);
}

/** Every call of `rateLimitIpKey` in one file's source. */
export function keyCalls(file: string, source: string): Read[] {
  const code = withoutComments(source);

  return [...code.matchAll(KEY_CALL)].map((match) => {
    const line = code.slice(0, match.index).split('\n').length;

    return { file, line, text: source.split('\n')[line - 1] ?? '' };
  });
}

function files(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);

    if (entry.isDirectory()) return files(path);

    return entry.name.endsWith('.ts') ? [path] : [];
  });
}

const sources = SOURCES.flatMap((dir) => files(join(PACKAGES, dir))).map((path) => ({
  file: relative(PACKAGES, path).replaceAll('\\', '/'),
  source: readFileSync(path, 'utf8'),
}));

const kept = (read: Read) =>
  KEPT.some(([where, pattern]) => where === read.file && pattern.test(read.text));

describe('per-IP counter keys', () => {
  const reads = sources.flatMap(({ file, source }) => rawReads(file, source));

  it('pass every request IP through ipKey, apart from the reads that keep it whole', () => {
    expect(reads.filter((read) => !kept(read))).toEqual([]);
  });

  it('lists only reads that are still in the code', () => {
    const unused = KEPT.filter(
      ([where, pattern]) => !reads.some(({ file, text }) => file === where && pattern.test(text)),
    );

    expect(unused).toEqual([]);
  });

  it('call rateLimitIpKey only in the throttle and the auth-trpc fallback', () => {
    const calls = sources.flatMap(({ file, source }) => keyCalls(file, source));

    expect(calls.filter(({ file }) => !KEY_CALLERS.includes(file))).toEqual([]);
    expect(calls.map(({ file }) => file).sort()).toEqual([...KEY_CALLERS].sort());
  });
});

describe('the per-IP key guard', () => {
  const door = 'auth/src/flows/new-door.ts';
  const caught = (source: string, file = door) => rawReads(file, source).length;

  it.each([
    ['a member read', "await core.rateLimit('d', meta.ip, meta);"],
    ['an optional member read', "await core.rateLimit('d', meta?.ip, meta);"],
    ['a read behind a receiver', "await core.rateLimit('d', input.meta.ip, input.meta);"],
    ['a single-quoted bracket read', "await core.rateLimit('d', meta['ip'], meta);"],
    ['a double-quoted bracket read', 'await core.rateLimit("d", meta["ip"], meta);'],
    ['an optional bracket read', "await core.rateLimit('d', input.meta?.['ip'], meta);"],
    ['a destructure', 'const { ip } = meta;'],
    ['a destructure with other keys', 'const { userAgent, ip } = input.meta;'],
    ['a renaming destructure', 'const { ip: address } = meta;'],
    ['a multi-line destructure', 'const {\n  userAgent,\n  ip,\n} = meta;'],
    ['a nested destructure', 'const { meta: { ip } } = input;'],
    ['a destructured parameter', 'function key({ meta: { ip } }: Input) {}'],
    ['a parameter typed RequestMeta', 'function key({ ip }: RequestMeta) {}'],
    ['rateLimitIpKey in the core', "await core.rateLimit('d', rateLimitIpKey(meta.ip), meta);"],
  ])('catches %s', (_, source) => {
    expect(caught(source)).toBe(1);
  });

  it.each([
    ['the throttle key', "await core.rateLimit('d', core.throttle.ipKey(meta.ip), meta);"],
    ['the key behind a receiver', "limit(r, 'd', r.core.throttle.ipKey(input.meta.ip), meta);"],
    ['an unrelated ip', 'const { ip } = login;'],
    ['a comment', '// keyed on meta.ip once'],
    ['a block comment', '/* const { ip } = meta; */'],
    ['an object literal that builds a meta', "await flow({ meta: { ip: '203.0.113.7' } });"],
    ['a meta literal assigned', 'const input = { meta: { ip: address }, rememberMe };'],
  ])('leaves %s alone', (_, source) => {
    expect(caught(source)).toBe(0);
  });

  it('allows the rateLimitIpKey fallback only in auth-trpc', () => {
    const fallback = 'return throttle.ipKey ? throttle.ipKey(meta.ip) : rateLimitIpKey(meta.ip);';

    expect(caught(fallback, FALLBACK)).toBe(0);
    expect(caught(fallback)).toBe(1);
    expect(keyCalls(door, 'rateLimitIpKey(address, 48);')).toHaveLength(1);
    expect(keyCalls(door, 'export function rateLimitIpKey(ip: string) {}')).toHaveLength(0);
  });
});
