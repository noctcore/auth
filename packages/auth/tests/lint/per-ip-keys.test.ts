// Every per-IP counter keys on `throttle.ipKey(meta.ip)`, never on the address
// as written: a door that keyed on the raw text would give each spelling of
// an address, and each address of an IPv6 /64, a budget of its own (A179).
//
// This reads every source file of the core and the adapters and fails on a
// read of the request IP from a `meta` object that is not passed straight to
// `ipKey(...)` and is not one of the reads listed below, which keep the full
// address on purpose (a record shown to people, the captcha check) or hand
// it to the throttle, which keys it itself. It catches `meta.ip`, `meta?.ip`,
// `meta!.ip`, `meta['ip']` and `meta["ip"]` behind any receiver
// (`input.meta.ip`), and `ip` destructured from a meta object
// (`const { ip } = meta`), from a `meta` key of any destructuring pattern
// (`{ meta: { ip }, body } = input`, with a default, as a function or callback
// parameter, typed or not), or from a parameter typed `RequestMeta` (also as
// `Readonly<RequestMeta>`, `Pick<RequestMeta, 'ip'>` and the like).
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

/** `meta.ip`, `meta?.ip`, `meta!.ip`, `meta['ip']`, `meta?.["ip"]`, behind any receiver. */
const MEMBER = /\bmeta\s*!?\s*(?:\?\.|\.)\s*ip\b|\bmeta\s*!?\s*(?:\?\.)?\s*\[\s*(['"`])ip\1\s*\]/gu;

/**
 * `ip` destructured from a meta object, or from a parameter typed
 * `RequestMeta` (alone or inside a generic such as `Readonly<RequestMeta>`).
 * A `meta` key of a larger pattern is found by `nestedMetaReads`.
 */
const DESTRUCTURED = [
  /\{[^{}]*\bip\b[^{}]*\}\s*=\s*[\w.?!]*\bmeta\b/gu,
  /\{[^{}]*\bip\b[^{}]*\}\s*:\s*(?:[A-Za-z]+<\s*)*RequestMeta\b/gu,
];

/** A `meta` key whose value is an object (a nested pattern, or a literal). */
const META_KEY = /\bmeta\s*:\s*\{/gu;

/** A call of `rateLimitIpKey`, not its declaration. */
const KEY_CALL = /(?<!function\s)\brateLimitIpKey\s*\(/gu;

/** Blanks everything but line breaks, so every offset and line stays put. */
const blank = (text: string): string => text.replace(/[^\n]/gu, ' ');

const REGEX_KEYWORDS = new Set([
  'return',
  'typeof',
  'case',
  'in',
  'of',
  'delete',
  'void',
  'throw',
  'new',
  'else',
  'do',
  'instanceof',
  'yield',
  'await',
]);

/** Whether a `/` at `index` opens a regex literal (the usual heuristic: not after a value). */
function startsRegex(text: string, index: number): boolean {
  let j = index - 1;

  while (j >= 0 && /\s/u.test(text.charAt(j))) j -= 1;

  if (j < 0) return true;

  const last = text.charAt(j);

  if (last === ')' || last === ']' || last === "'" || last === '"' || last === '`') return false;

  if (!/[\w$]/u.test(last)) return true;

  let start = j;

  while (start > 0 && /[\w$]/u.test(text.charAt(start - 1))) start -= 1;

  return REGEX_KEYWORDS.has(text.slice(start, j + 1));
}

/** The index just past the closing `/` of the regex literal opened at `open`, or `open + 1` if none on the line. */
function regexEnd(text: string, open: number): number {
  let inClass = false;

  for (let i = open + 1; i < text.length; i += 1) {
    const char = text.charAt(i);

    if (char === '\n') return open + 1;

    if (char === '\\') i += 1;
    else if (char === '[') inClass = true;
    else if (char === ']') inClass = false;
    else if (char === '/' && !inClass) return i + 1;
  }

  return open + 1;
}

/**
 * Blanks comments, keeping every offset and line break where it was. String and
 * template literals are skipped, so a `//` inside one does not start a comment;
 * with `strings` their contents are blanked too (the quotes stay), which keeps
 * a brace or a `meta.ip` inside a string from being read as code.
 */
function withoutComments(text: string, strings = false): string {
  const out: string[] = [];
  const templates: number[] = [];
  let mode: 'code' | "'" | '"' | '`' = 'code';
  let depth = 0;
  let i = 0;

  const put = (chunk: string, inString: boolean): void => {
    out.push(strings && inString ? blank(chunk) : chunk);
  };

  while (i < text.length) {
    const char = text.charAt(i);

    if (mode === 'code') {
      if (text.startsWith('//', i)) {
        const end = text.indexOf('\n', i);
        const stop = end === -1 ? text.length : end;

        out.push(blank(text.slice(i, stop)));
        i = stop;
      } else if (text.startsWith('/*', i)) {
        const end = text.indexOf('*/', i + 2);
        const stop = end === -1 ? text.length : end + 2;

        out.push(blank(text.slice(i, stop)));
        i = stop;
      } else if (char === '/' && startsRegex(text, i) && regexEnd(text, i) > i + 1) {
        const stop = regexEnd(text, i);
        const body = text.slice(i + 1, stop - 1);

        out.push('/', strings ? blank(body) : body, '/');
        i = stop;
      } else {
        if (char === "'" || char === '"' || char === '`') mode = char;
        else if (char === '{') depth += 1;
        else if (char === '}') {
          if (templates.at(-1) === depth) {
            templates.pop();
            mode = '`';
          } else depth -= 1;
        }

        out.push(char);
        i += 1;
      }
    } else if (char === '\\') {
      put(text.slice(i, i + 2), true);
      i += 2;
    } else if (char === mode) {
      out.push(char);
      mode = 'code';
      i += 1;
    } else if (mode === '`' && text.startsWith('${', i)) {
      templates.push(depth);
      out.push('${');
      mode = 'code';
      i += 2;
    } else if (char === '\n' && mode !== '`') {
      out.push(char);
      mode = 'code';
      i += 1;
    } else {
      put(char, true);
      i += 1;
    }
  }

  return out.join('');
}

const OPENERS = '({[';
const CLOSERS = ')}]';

/** The index of the bracket that closes the one at `open`, or -1. */
function closing(code: string, open: number): number {
  let depth = 0;

  for (let i = open; i < code.length; i += 1) {
    const char = code.charAt(i);

    if (OPENERS.includes(char)) depth += 1;
    else if (CLOSERS.includes(char)) {
      depth -= 1;

      if (depth === 0) return i;
    }
  }

  return -1;
}

/** The index of the nearest bracket before `from` that is still open there, or -1. */
function enclosing(code: string, from: number): number {
  let depth = 0;

  for (let i = from - 1; i >= 0; i -= 1) {
    const char = code.charAt(i);

    if (CLOSERS.includes(char)) depth += 1;
    else if (OPENERS.includes(char)) {
      if (depth === 0) return i;

      depth -= 1;
    }
  }

  return -1;
}

/** The text before `index` without trailing spaces. */
const before = (code: string, index: number): string => code.slice(0, index).trimEnd();

/** The text without the decorators (`@Req()`, `@Inject(X)`, `@Body`) at its end. */
function withoutDecorators(head: string): string {
  let rest = head;

  for (;;) {
    if (rest.endsWith(')')) {
      const open = enclosing(rest, rest.length - 1);
      const name = open === -1 ? undefined : /@[\w$.]+$/u.exec(rest.slice(0, open));

      if (!name) return rest;

      rest = rest.slice(0, name.index).trimEnd();
    } else {
      const name = /@[\w$.]+$/u.exec(rest);

      if (!name) return rest;

      rest = rest.slice(0, name.index).trimEnd();
    }
  }
}

/**
 * Whether the object between `open` and `close` is a destructuring pattern or a
 * parameter list entry (not a literal): it follows `const`, `let`, `var`, `(` or
 * `,`, and is followed by `=`, `of`/`in`, a type annotation, or a `)` or `,`
 * that ends the parameters of an arrow function or a function.
 */
function isPattern(code: string, open: number, close: number): boolean {
  const head = withoutDecorators(before(code, open));

  if (!/(?:[(,]|\b(?:const|let|var))$/u.test(head)) return false;

  const tail = code.slice(close + 1);

  if (/^\s*=(?![=>])/u.test(tail) || /^\s*(?:of|in)\b/u.test(tail)) return true;
  if (/^\s*:\s*(?:[A-Z{]|readonly\b)/u.test(tail)) return true;
  if (!/^\s*[),]/u.test(tail)) return false;

  const paren = enclosing(code, close + 1);
  const end = paren === -1 ? -1 : closing(code, paren);

  return end !== -1 && /^\s*(?::[^;{}=]*)?(?:=>|\{)/u.test(code.slice(end + 1));
}

/** The offsets of `ip` read through a `meta` key of a destructuring pattern. */
function nestedMetaReads(code: string, raw: string): number[] {
  const offsets: number[] = [];

  for (const match of code.matchAll(META_KEY)) {
    const inner = match.index + match[0].length - 1;
    const innerEnd = closing(code, inner);

    if (innerEnd === -1) continue;

    // Keys of the nested object itself, not of objects inside it. They are read
    // from the text that still has its strings, so 'ip' and ['ip'] count too.
    let level = 0;
    let keys = '';

    for (let i = inner + 1; i < innerEnd; i += 1) {
      const char = code.charAt(i);

      if (char === '{') level += 1;
      else if (char === '}') level -= 1;
      else if (level === 0) keys += raw.charAt(i);
    }

    if (!/\bip\b/u.test(keys)) continue;

    let open = enclosing(code, match.index);

    while (open !== -1 && code.charAt(open) === '{') {
      const parent = enclosing(code, open);

      // A pattern nested in a property value of a wider pattern: judge the whole.
      if (!before(code, open).endsWith(':') || code.charAt(parent) !== '{') break;

      open = parent;
    }

    if (open === -1 || code.charAt(open) !== '{') continue;

    const close = closing(code, open);

    if (close !== -1 && isPattern(code, open, close)) offsets.push(match.index);
  }

  return offsets;
}

/** Blanks every read passed straight to a key function, so it is not counted as a raw read. */
function withoutKeyed(text: string, file: string): string {
  const keyers = file === FALLBACK ? '(?:ipKey|rateLimitIpKey)' : 'ipKey';

  const keyed = new RegExp(
    `\\b${keyers}\\(\\s*[\\w.?!]*meta\\s*!?\\s*(?:\\?\\.|\\.)\\s*ip\\s*\\)`,
    'gu',
  );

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

  const offsets = [
    ...[MEMBER, ...DESTRUCTURED].flatMap((pattern) =>
      [...unkeyed.matchAll(pattern)].map((match) => match.index),
    ),
    ...nestedMetaReads(withoutComments(source, true), code),
  ];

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
    ['a non-null member read', "await core.rateLimit('d', ctx.meta!.ip, meta);"],
    ['a non-null optional read', "await core.rateLimit('d', ctx.meta!?.ip, meta);"],
    ['a non-null bracket read', "await core.rateLimit('d', meta!['ip'], meta);"],
    ['a nested destructure that is not the last key', 'const { meta: { ip }, body } = input;'],
    ['a nested destructure after other keys', 'const { body, meta: { ip, userAgent } } = input;'],
    ['a renaming nested destructure', 'const { meta: { ip: address }, body } = input;'],
    ['a nested destructure two levels down', 'const { input: { meta: { ip } } } = ctx;'],
    ['a nested destructure with a default', 'const { meta: { ip } = fallback, body } = input;'],
    ['an untyped arrow parameter', 'const key = ({ meta: { ip } }) => ip;'],
    ['an untyped async callback parameter', 'run(async ({ meta: { ip } }) => ip);'],
    ['an untyped callback parameter before others', 'run(({ meta: { ip } }, ctx) => ip);'],
    [
      'an inline-typed arrow parameter',
      'const key = ({ meta: { ip } }: { meta: RequestMeta }) => ip;',
    ],
    ['a parameter with a default', 'function key({ meta: { ip } = fallback }: Input) {}'],
    ['a function parameter with a return type', 'function key({ meta: { ip } }): string {}'],
    ['a for-of destructure', 'for (const { meta: { ip } } of requests) {}'],
    ['a parameter typed Readonly<RequestMeta>', 'function key({ ip }: Readonly<RequestMeta>) {}'],
    ['a parameter typed Pick<RequestMeta>', "function key({ ip }: Pick<RequestMeta, 'ip'>) {}"],
    ['a destructure of a non-null meta', 'const { ip } = input.meta!;'],
    ['a read after a string holding two slashes', "const u = 'https://x'; const { ip } = meta;"],
    ['a read after a template holding two slashes', 'const u = `//${a}//`; const { ip } = meta;'],
    ['a decorated parameter', 'handle(@Req() { meta: { ip } }: Input) {}'],
    ['a decorated parameter with other keys', 'handle(@Body() { meta: { ip }, body }: Input) {}'],
    ['a decorated constructor parameter', 'constructor(@Inject(X) { meta: { ip } }: Input) {}'],
    ['a parameter with two decorators', 'handle(@A() @B.c(1, (2)) { meta: { ip } }: Input) {}'],
    ['a decorator without a call', 'handle(@Req { meta: { ip } }: Input) {}'],
    ['a single-quoted key', "const { meta: { 'ip': a } } = input;"],
    ['a double-quoted key', 'const { meta: { "ip": a } } = input;'],
    ['a computed key', "const { meta: { ['ip']: a } } = input;"],
    ['a read after a quote in a regex', "const re = /'/u; const { meta: { ip } } = input;"],
    ['a read after a backtick in a regex', 'const re = /`/u; const { ip } = meta;'],
    ['a read after a class holding a slash', 'const re = /[/"]/u; const { meta: { ip } } = input;'],
    ['a read after a returned regex', "return /'/u.test(x) && ({ meta: { ip } } = input);"],
    ['a read after a quote in a comment', "// don't\nconst { ip } = meta;"],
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
    ['a meta literal returned', 'return { meta: { ip: address }, body };'],
    ['a meta literal in a call with more arguments', 'flow({ meta: { ip: address }, body }, ctx);'],
    ['a meta literal in a ternary', 'const m = ok ? { meta: { ip: address } } : Other;'],
    ['a meta literal in a call chain', 'run(a, { meta: { ip } }).then((r) => r);'],
    ['a type literal', 'function key(input: { meta: { ip: string } }) {}'],
    ['a decorated call argument', 'handle(@Req() other({ meta: { ip: address } }));'],
    ['a division', 'const half = total / 2; flow({ meta: { ip: address } }, a / b);'],
    ['a pattern in a string', "const text = 'const { meta: { ip } } = input';"],
    ['a braces string before a literal', "const t = '{'; flow({ meta: { ip: address } });"],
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
