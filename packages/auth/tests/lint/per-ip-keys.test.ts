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
// (`input.meta.ip`), also parenthesised or doubly non-null (`(meta).ip`,
// `(meta)!.ip`, `meta!!.ip`) or read through a cast (`(<RequestMeta>x).ip`,
// `(x as RequestMeta).ip`), and `ip` destructured from a meta object
// (`const { ip } = meta`, also `(meta)`, `meta!!` or a cast of any value to
// `RequestMeta`), from a `meta` key of any destructuring pattern
// (`{ meta: { ip }, body } = input`, with a default, as a function or callback
// parameter, typed or not), or from a parameter whose type mentions
// `RequestMeta`: qualified (`Types.RequestMeta`), in a generic
// (`Readonly<Types.RequestMeta>`, `Pick<RequestMeta, 'ip'>`) or composed
// (`Record<string, string> & RequestMeta`).
// `rateLimitIpKey(...)`, which ignores the app's `throttle.ipv6Prefix`, is
// allowed only as the auth-trpc stand-in fallback; in the core a call to it
// outside the throttle fails. It reads text, not types: the IP read through
// a renamed copy of `meta` (`const m = meta; m.ip`) is not seen. Every check
// runs over two readings of the source, one with comments blanked by a plain
// regex and one by a lexer that also skips strings and regex literals; a read
// found in either counts, so the lexer can only add reads.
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

/** The same read with the `meta` parenthesised, doubly non-null, or cast to `RequestMeta`. */
const MEMBER_WRAPPED = [
  // `(meta).ip`, `(input.meta)!.ip`, `(meta)!!['ip']`, `meta!!.ip`
  /(?:(?<![\w$)\]]\s*)|(?<=\b(?:return|await|typeof|void|yield|case|in|of|throw|delete)\s*))\(\s*[\w$.?!]*\bmeta\s*(?:!\s*)*\)\s*(?:!\s*)*(?:\?\.\s*ip\b|\.\s*ip\b|(?:\?\.)?\s*\[\s*(['"`])ip\1\s*\])/gu,
  /\bmeta\s*!\s*!\s*(?:!\s*)*(?:\?\.\s*ip\b|\.\s*ip\b|(?:\?\.)?\s*\[\s*(['"`])ip\1\s*\])/gu,
  // `(<RequestMeta>x).ip`, `(<Readonly<Types.RequestMeta>>x)!.ip`, `(x as RequestMeta).ip`
  /(?:(?<![\w$)\]]\s*)|(?<=\b(?:return|await|typeof|void|yield|case|in|of|throw|delete)\s*))\(\s*(?:<[^;()]*?\bRequestMeta\b[^;()]*?>[^;()]*|[^;()]*\bas\s+[^;()]*\bRequestMeta\b[^;()]*)\)\s*(?:!\s*)*(?:\?\.\s*ip\b|\.\s*ip\b|(?:\?\.)?\s*\[\s*(['"`])ip\1\s*\])/gu,
];

/**
 * `ip` destructured from a meta object, or from a parameter typed
 * `RequestMeta` (alone or inside a generic such as `Readonly<RequestMeta>`).
 * A `meta` key of a larger pattern is found by `nestedMetaReads`.
 */
const DESTRUCTURED = [
  /\{[^{}]*\bip\b[^{}]*\}\s*=\s*[\w.?!]*\bmeta\b/gu,
  /\{[^{}]*\bip\b[^{}]*\}\s*:\s*(?:[A-Za-z]+<\s*)*RequestMeta\b/gu,
  // The source parenthesised or doubly non-null: `= (meta)`, `= meta!!`.
  /\{[^{}]*\bip\b[^{}]*\}\s*=\s*\(+\s*[\w.?!]*\bmeta\b/gu,
  // The source cast to `RequestMeta`: `= <RequestMeta>x`, `= (x as Types.RequestMeta)`.
  /\{[^{}]*\bip\b[^{}]*\}\s*=\s*\(*\s*(?:<[^;()]*?\bRequestMeta\b[^;()]*?>|[\w$.?!]+\s+as\s+[^;()]*\bRequestMeta\b)/gu,
  // A `meta` key of a pattern that ends in `= value` or a type annotation. The
  // bracket scanner (`nestedMetaReads`) goes further; this regex stays as the
  // floor it can never fall below.
  /\bmeta\s*:\s*\{[^{}]*\bip\b[^{}]*\}[^{}=;]*\}\s*(?:=(?![=>])|:\s*[A-Z])/gu,
];

/** A `meta` key, bare or quoted, whose value is an object (a nested pattern, or a literal). */
const META_KEY = /(?:\bmeta\b|'meta'|"meta")\s*:\s*\{/gu;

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

/** Whether a `/` at `index` opens a regex literal (best effort: the union with the plain-regex reads is the floor). */
function startsRegex(text: string, index: number): boolean {
  let j = index - 1;

  while (j >= 0 && /\s/u.test(text.charAt(j))) j -= 1;

  if (j < 0) return true;

  const last = text.charAt(j);
  const prev = text.charAt(j - 1);

  if (last === "'" || last === '"' || last === '`' || last === ']') return false;

  // After `)` only the head of `if`, `while`, `for` and `with` leaves room for a regex.
  if (last === ')') {
    const open = enclosing(text, j);
    const word = /([\w$]+)\s*$/u.exec(text.slice(0, Math.max(open, 0)));

    return open !== -1 && ['if', 'while', 'for', 'with'].includes(word?.[1] ?? '');
  }

  // Postfix `++` and `--`, and a TypeScript non-null `!` after a value, are followed by division.
  if ((last === '+' || last === '-') && prev === last) return false;

  if (last === '!') return !/[\w$)\]]/u.test(text.slice(0, j).trimEnd().slice(-1));

  if (!/[\w$]/u.test(last)) return true;

  let start = j;

  while (start > 0 && /[\w$]/u.test(text.charAt(start - 1))) start -= 1;

  // A property name (`x.in`) is a value, not a keyword.
  const dot = text.slice(0, start).trimEnd();

  if (dot.endsWith('.') && !dot.endsWith('..')) return false;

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
export function withoutComments(text: string, strings = false): string {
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
      } else if (text.startsWith('/*', i) && text.includes('*/', i + 2)) {
        const stop = text.indexOf('*/', i + 2) + 2;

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

/** The text up to the `<...>` type arguments that end it, if any. */
function withoutTypeArguments(text: string): string {
  if (!text.endsWith('>')) return text;

  let depth = 0;

  for (let i = text.length - 1; i >= 0; i -= 1) {
    const char = text.charAt(i);

    if (char === '>') depth += 1;
    else if (char === '<') {
      depth -= 1;

      if (depth === 0) return text.slice(0, i);
    }
  }

  return text;
}

/** The text without the decorators (`@Req()`, `@Inject<Foo>(X)`, `@Body`) at its end. */
function withoutDecorators(head: string): string {
  let rest = head;

  for (;;) {
    let name: RegExpExecArray | null;

    if (rest.endsWith(')')) {
      const open = enclosing(rest, rest.length - 1);

      name = open === -1 ? null : /@[\w$.]+$/u.exec(withoutTypeArguments(rest.slice(0, open)));
    } else {
      name = /@[\w$.]+$/u.exec(withoutTypeArguments(rest));
    }

    if (!name) return rest;

    rest = rest.slice(0, name.index).trimEnd();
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

  // The key is looked up in the text that still has its strings (`'meta'`), the
  // structure in the copy with them blanked; the offsets are the same.
  for (const match of raw.matchAll(META_KEY)) {
    const inner = match.index + match[0].length - 1;
    const innerEnd = code.charAt(inner) === '{' ? closing(code, inner) : -1;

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

    let close = closing(code, open);

    // An array pattern around it (`[{ meta: { ip } }] = rows`): judge the array.
    while (close !== -1 && /^\s*\]/u.test(code.slice(close + 1))) {
      const bracket = enclosing(code, open);

      if (bracket === -1 || code.charAt(bracket) !== '[') break;

      open = bracket;
      close = closing(code, bracket);
    }

    if (close !== -1 && isPattern(code, open, close)) offsets.push(match.index);
  }

  return offsets;
}

/** A destructuring pattern that reads `ip`, up to the `:` that starts its type annotation. */
const TYPED_PATTERN = /\{[^{}]*\bip\b[^{}]*\}\s*:/gu;

/** The type annotation starting at `from`: up to the `,`, `)`, `=`, `;` or closer that ends it. */
function typeText(code: string, from: number): string {
  let depth = 0;

  for (let i = from; i < code.length; i += 1) {
    const char = code.charAt(i);
    const next = code.charAt(i + 1);

    if (char === '=' && next === '>') i += 1;
    else if ('<([{'.includes(char)) depth += 1;
    else if ('>)]}'.includes(char)) {
      depth -= 1;

      if (depth < 0) return code.slice(from, i);
    } else if (depth === 0 && (char === ',' || char === ';' || char === '=')) {
      return code.slice(from, i);
    }
  }

  return code.slice(from);
}

/** The offsets of `ip` destructured from a parameter whose type mentions `RequestMeta`, however it is qualified or composed. */
function typedReads(code: string): number[] {
  return [...code.matchAll(TYPED_PATTERN)]
    .filter((match) => /\bRequestMeta\b/u.test(typeText(code, match.index + match[0].length)))
    .map((match) => match.index);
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

/** Comments blanked by a plain regex: no lexing, so it cannot lose sync (the floor of every check). */
function withoutCommentsPlain(text: string): string {
  return text.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/gu, blank);
}

/**
 * The two readings of a source every check runs over: comments blanked by the
 * plain regex, and by the lexer that also skips strings and regex literals. A
 * read found in either counts, so a lexer that loses sync on valid code can only
 * add reads, never hide the ones the plain regex finds.
 */
const readings = (source: string): string[] => [
  withoutCommentsPlain(source),
  withoutComments(source),
];

/** The reads at `offsets` of `source`, one per line. */
function onLines(file: string, source: string, offsets: readonly number[]): Read[] {
  const lines = source.split('\n');

  const found = new Map<number, Read>();

  for (const offset of offsets) {
    const line = source.slice(0, offset).split('\n').length;

    if (!found.has(line)) found.set(line, { file, line, text: lines[line - 1] ?? '' });
  }

  return [...found.values()].sort((a, b) => a.line - b.line);
}

/** Every unkeyed read of a request IP in one file's source. */
export function rawReads(file: string, source: string): Read[] {
  const offsets = readings(source).flatMap((code) => {
    const unkeyed = withoutKeyed(code, file);

    return [
      ...[MEMBER, ...MEMBER_WRAPPED, ...DESTRUCTURED].flatMap((pattern) =>
        [...unkeyed.matchAll(pattern)].map((match) => match.index),
      ),
      ...typedReads(unkeyed),
    ];
  });

  const lexed = withoutComments(source);

  return onLines(file, source, [
    ...offsets,
    ...nestedMetaReads(withoutComments(source, true), lexed),
  ]);
}

/** Every call of `rateLimitIpKey` in one file's source. */
export function keyCalls(file: string, source: string): Read[] {
  return onLines(
    file,
    source,
    readings(source).flatMap((code) => [...code.matchAll(KEY_CALL)].map((match) => match.index)),
  );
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
    ['a read after an unclosed block comment opener', 'const g = "a/*";\nconst { ip } = meta;'],
    ['a read after a bare unclosed block comment', '/* never closed\nconst { ip } = meta;'],
    ['a read after a quote in a comment', "// don't\nconst { ip } = meta;"],
    ['a destructured parameter', 'function key({ meta: { ip } }: Input) {}'],
    ['a parameter typed RequestMeta', 'function key({ ip }: RequestMeta) {}'],
    ['a returned parenthesised receiver', 'return (meta).ip;'],
    ['an awaited parenthesised cast', 'await (x as RequestMeta).ip;'],
    ['a parenthesised receiver', "await core.rateLimit('d', (meta).ip, meta);"],
    [
      'a parenthesised receiver behind a receiver',
      "await core.rateLimit('d', (input.meta).ip, meta);",
    ],
    ['a parenthesised non-null receiver', "await core.rateLimit('d', (meta)!.ip, meta);"],
    ['a parenthesised optional receiver', "await core.rateLimit('d', (meta)?.ip, meta);"],
    ['a parenthesised bracket read', "await core.rateLimit('d', (meta)['ip'], meta);"],
    ['a doubled non-null read', "await core.rateLimit('d', meta!!.ip, meta);"],
    ['a doubled non-null bracket read', "await core.rateLimit('d', meta!!['ip'], meta);"],
    ['a tripled non-null read', "await core.rateLimit('d', ctx.meta!!!.ip, meta);"],
    [
      'a read through an angle-bracket cast',
      "await core.rateLimit('d', (<RequestMeta>x).ip, meta);",
    ],
    [
      'a read through a qualified cast',
      "await core.rateLimit('d', (<Types.RequestMeta>x)!.ip, meta);",
    ],
    [
      'a read through a composed cast',
      "await core.rateLimit('d', (<Readonly<Types.RequestMeta>>x).ip, meta);",
    ],
    ['a read through an as cast', "await core.rateLimit('d', (x as RequestMeta).ip, meta);"],
    [
      'a read through a qualified as cast',
      "await core.rateLimit('d', (x as Types.RequestMeta)?.ip, meta);",
    ],
    ['a destructure of a parenthesised meta', 'const { ip } = (meta);'],
    ['a destructure of a doubled non-null meta', 'const { ip } = input.meta!!;'],
    ['a destructure of an angle-bracket cast', 'const { ip } = <RequestMeta>meta;'],
    ['a destructure of a composed angle-bracket cast', 'const { ip } = <Readonly<RequestMeta>>x;'],
    ['a destructure of an as cast', 'const { ip } = x as RequestMeta;'],
    ['a destructure of a parenthesised as cast', 'const { ip } = (x as Types.RequestMeta);'],
    ['a parameter typed Types.RequestMeta', 'function key({ ip }: Types.RequestMeta) {}'],
    [
      'a parameter typed Readonly<Types.RequestMeta>',
      'function key({ ip }: Readonly<Types.RequestMeta>) {}',
    ],
    [
      'a parameter typed with an intersection after',
      'function key({ ip }: Record<string, string> & RequestMeta) {}',
    ],
    [
      'a parameter typed with an intersection before',
      'function key({ ip }: RequestMeta & { id: string }) {}',
    ],
    ['a parameter typed with a union', 'function key({ ip }: RequestMeta | undefined) {}'],
    [
      'a parameter typed deeply qualified',
      'function key({ ip }: Readonly<A.B.RequestMeta>, b: number) {}',
    ],
    [
      'a typed parameter with a default',
      'function key({ ip }: Partial<Types.RequestMeta> = {}) {}',
    ],
    ['a typed variable destructure', 'const { ip }: Types.RequestMeta = source;'],
    [
      'an arrow parameter typed through a composed type',
      'const key = ({ ip }: Omit<Types.RequestMeta, "x"> & Extra) => ip;',
    ],
    ['rateLimitIpKey in the core', "await core.rateLimit('d', rateLimitIpKey(meta.ip), meta);"],
  ])('catches %s', (_, source) => {
    expect(caught(source)).toBe(1);
  });

  // Inputs that desynchronise a lexer on valid code, decorated and array patterns, quoted
  // keys and more. Every one must be caught: the plain-regex reading is the floor.
  it.each([
    'handle(@Req() { meta: { ip } }: Input) {}',
    'handle(@Body() { meta: { ip }, body }: Input) {}',
    'constructor(@Inject(X) { meta: { ip } }: Input) {}',
    "const { meta: { 'ip': a } } = input;",
    "const { meta: { ['ip']: a } } = input;",
    'const { meta: { "ip": a } } = input;',
    "const re = /'/u; const { meta: { ip } } = input;",
    "const re = /'/u;\nconst { meta: { ip } } = input;",
    'const re = /`/u;\nconst { meta: { ip } } = input;',
    'const re = /`/u; const x = 1;\nconst a = 2;\nconst { meta: { ip } } = input;',
    'const z = a / b / c; const { meta: { ip } } = input;',
    'x = y / 2; const { meta: { ip } } = input',
    'function f() { return /re/.test(s); }\nconst { meta: { ip } } = input;',
    "function f() { return /'/.test(s); }\nconst { meta: { ip } } = input;",
    'if (ok) /re/.test(s);\nconst { meta: { ip } } = input;',
    'if (ok) /`/.test(s);\nconst { meta: { ip } } = input;',
    "if (ok) /'/.test(s); const { meta: { ip } } = input;",
    "if (ok) /'/.test(s);\nconst { meta: { ip } } = input;",
    'if (ok) /`/.test(s);\nconst { ip } = meta;',
    'if (ok) /`/.test(s);\nf(meta.ip);',
    'const t = `a${"}"}b${/`/.source}c`; const { meta: { ip } } = input;',
    "const t = `a${'x'}${`in${1}`}`;\nconst { meta: { ip } } = input;",
    'const t = `${a / b}`; const { meta: { ip } } = input;',
    'const t = `${/}/.source}`; const { meta: { ip } } = input;',
    'a = i++ / 2; const { meta: { ip } } = input; b = c / d;',
    'a = x! / 2; const { meta: { ip } } = input; b = c / d;',
    'a = obj.in / 2; const { meta: { ip } } = input; b = c / d;',
    'a = {}.x; b = ({}) / 2; const { meta: { ip } } = input; c = d / e;',
    'a = i-- / 2; const { meta: { ip } } = input; b = c / 2;',
    'const n = (x as number)! / 2, { meta: { ip } } = input, q = 1 / 3;',
    'const a = b++ / 2, { meta: { ip } } = input; c = "/";',
    "a = i++ / 2; s = '/';\nconst { meta: { ip } } = input;",
    "a = i++ / 2; s = '/`';\nconst { meta: { ip } } = input;\nconst t = `x`;",
    'a = i++ / 2; s = "/`";\nconst { meta: { ip } } = input;\nconst t = `x`;',
    "const a = '//', b = '/*'; const { meta: { ip } } = input;\nconst c = '*/';",
    "const a = '/*'; const { meta: { ip } } = input; const b = '*/';",
    'const a = `/*`; const { meta: { ip } } = input; const b = `*/`;',
    "// it's\nconst { meta: { ip } } = input;",
    '/* `` */ const { meta: { ip } } = input;',
    'handle(@Inject<Foo>() { meta: { ip } }: Input) {}',
    'handle(@Body(new Pipe({ a: ")" })) { meta: { ip } }: Input) {}',
    "handle(@Body(')') { meta: { ip } }: Input) {}",
    'handle(@Body(forwardRef(() => X)) { meta: { ip } }: Input) {}',
    'handle(@Req() req: R, @Body() { meta: { ip } }: Input) {}',
    'handle(@x.y.z() { meta: { ip } }: Input) {}',
    'handle(@(foo)() { meta: { ip } }: Input) {}',
    'handle(@foo!() { meta: { ip } }: Input) {}',
    'handle(@Body() { meta: { ip } }) {}',
    '({ meta: { ip } } = input);',
    'let ip; ({ meta: { ip } } = input);',
    'const [{ meta: { ip } }] = arr;',
    'function f([{ meta: { ip } }]: Input[]) {}',
    "const { 'meta': { ip } } = input;",
    'const { meta: { ip } }: Input = input;',
    'const { meta: { ip } }: { meta: RequestMeta } = input;',
    'const { meta: { ip } }: readonly = input;',
    'export const { meta: { ip } } = input;',
    'const a = 1, { meta: { ip } } = input;',
    'for ({ meta: { ip } } of xs) {}',
    'class A { m({ meta: { ip } }: Input) {} }',
    'class A { m = ({ meta: { ip } }: Input) => ip; }',
    'const f = async function ({ meta: { ip } }: Input) {};',
    'const f = function* ({ meta: { ip } }) {};',
    'const { meta: { ip } } = input as Foo;',
    'const {meta:{ip}}=input;',
    'const { meta: {\n ip,\n userAgent } } = input;',
    'const { meta: { ip } = {} as M } = input;',
    'const { meta: { ip, ...rest } } = input;',
    'const { meta: { ip = "0" } } = input;',
    'const { meta: { ip } } = <Input>input;',
    'f(({ meta: { ip } }: Input) => ip);',
    'f(({ meta: { ip } }: Input): string => ip);',
    'f(({ meta: { ip } }: Input): { a: 1 } => ip);',
    'const k = ({ meta: { ip } }: Input) =>\n  ip;',
    'const k = ({ meta: { ip } }, b = (1)) => ip;',
    'const k = ({ meta: { ip } }, b = { a: 1 }) => ip;',
    'const k = ({ meta: { ip } }, b: Array<{ a: 1 }>) => ip;',
    'const k = ({ meta: { ip } }, b = (c) => c) => ip;',
    "if (ok) /'/.test(s); const t = '/*';\nconst { ip } = meta;\nawait core.rateLimit('d', meta.ip, meta);",
    "const n = i++ / 2 + '/'; const t = \"/*\";\nawait core.rateLimit('d', meta.ip, meta);\nconst { ip } = meta;",
    "const n = count! / 2 + '/'; const t = \"/*\";\nawait core.rateLimit('d', meta.ip, meta);",
    "if (ok) /`/.test(s);\nawait core.rateLimit('d', meta.ip, meta); // `",
    "const t = '/*';\nawait core.rateLimit('d', meta.ip, meta);",
    "const n = i++ / 2 + '/'; const t = '/*';\nawait core.rateLimit('d', meta.ip, meta);\nconst { ip } = meta;",
    "const half = total! / 2, glob = 'a/*';\nawait core.rateLimit('d', meta.ip, meta);\nrateLimitIpKey(meta.ip);",
    "const half = total! / 2, glob = 'src/**/*.ts';\nawait core.rateLimit('d', meta.ip, meta);",
    'const [{ meta: { ip } }] = rows;',
  ])('catches %j', (source) => {
    expect(caught(source)).toBeGreaterThan(0);
  });

  // The wrapped shapes behind the lexer's blind spots: the plain-regex reading finds them too.
  it.each([
    "if (ok) /`/.test(s);\nawait core.rateLimit('d', (meta)!.ip, meta);",
    "const n = i++ / 2 + '/'; const t = '/*';\nawait core.rateLimit('d', meta!!.ip, meta);",
    "const t = '/*';\nfunction key({ ip }: Readonly<Types.RequestMeta>) {}",
    "const t = '/*';\nconst { ip } = <RequestMeta>meta;",
  ])('catches the wrapped read in %j', (source) => {
    expect(caught(source)).toBeGreaterThan(0);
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
    ['a meta literal in a call chain', 'run(a, { meta: { ip } }).then((r) => r);'],
    ['a type literal', 'function key(input: { meta: { ip: string } }) {}'],
    ['a decorated call argument', 'handle(@Req() other({ meta: { ip: address } }));'],
    ['a division', 'const half = total / 2; flow({ meta: { ip: address } }, a / b);'],
    ['a call that takes meta', 'const parsed = parse(meta).ip;'],
    ['a call that takes a typed cast', 'const parsed = parse(x as RequestMeta).ip;'],
    ['a parenthesised other member', 'const a = (meta).userAgent;'],
    ['a parenthesised other receiver', 'const a = (login).ip;'],
    ['a doubled non-null other member', 'const a = meta!!.userAgent;'],
    ['a cast to another type', 'const a = (<Other>x).ip;'],
    ['an as cast to another type', 'const a = (x as Other).ip;'],
    ['a parameter typed through another type', 'function key({ ip }: Types.Login) {}'],
    [
      'a typed parameter followed by a meta parameter',
      'function key({ ip }: Login, meta: RequestMeta) {}',
    ],
    [
      'a generic that does not hold RequestMeta',
      'function key({ ip }: Readonly<Types.Login>, b: number) {}',
    ],
    ['a destructure of a cast to another type', 'const { ip } = <Login>x;'],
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
