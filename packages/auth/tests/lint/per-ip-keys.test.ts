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
// (`input.meta.ip`), also doubly non-null (`meta!!.ip`). Each of these shapes
// has a fixture, and nothing else is claimed:
// - a parenthesised receiver with one to three levels of parentheses
//   (`(meta).ip`, `((meta))!.ip`, `(((meta)))!.ip`, `(input['a'].meta).ip`),
//   after an operator, a keyword (`return`, `await`, `else`, `new`, `default`
//   and the like) or at the start of a statement, but not after a name or a
//   `)` (`parse(meta).ip` is a call);
// - a receiver cast to a type that mentions `RequestMeta` inside such
//   parentheses: `(<RequestMeta>x).ip`, `(<any>x as RequestMeta).ip`,
//   `(f() as RequestMeta).ip`, `(x as unknown as RequestMeta).ip`,
//   `(x satisfies RequestMeta).ip`, `(x as(RequestMeta)).ip`;
// - `ip` destructured from `meta` or a receiver of it, bare or in
//   parentheses or with `!`s (`const { ip } = meta`, `(meta)`, `meta!!`,
//   `((input.meta))`), or from a cast of a value to a type that mentions
//   `RequestMeta` (`foo() as RequestMeta`, `obj[k] as RequestMeta`,
//   `(await get()) as RequestMeta`, `<any>x as RequestMeta`, `x satisfies
//   RequestMeta`), with the source ending at its line break or `;`;
// - `ip` destructured from a `meta` key of any destructuring pattern
//   (`{ meta: { ip }, body } = input`, with a default, as a function or
//   callback parameter, typed or not);
// - `ip` destructured from a parameter or variable whose type annotation
//   mentions `RequestMeta`: `Types.RequestMeta`, `Readonly<Types.RequestMeta>`,
//   `Pick<RequestMeta, 'ip'>`, `Record<string, string> & RequestMeta`.
// Known limits of the parenthesis, cast and type reads (the plain patterns
// above them still catch the unwrapped forms, at any distance): the scans look
// at most 160 characters from the token they start at, so a destructuring
// pattern or a cast longer than that is not seen. A type annotation is read
// when a `RequestMeta` starts at most 152 characters after the `:` (the scan
// needs the word `Meta` inside the 160) and before the annotation ends, which is
// the first `,`, `;`, `=` (not `=>`) or unmatched closer at its own level
// (`{ ip }: A, b: RequestMeta` is a second parameter, not this type); the
// bare `{ ip }: RequestMeta` and `{ ip }: Readonly<RequestMeta>` forms have no
// such limit. A parenthesised receiver after `)`
// that is not a call (`if (ok) (meta).ip;`) is taken for a call and missed;
// a line break ends an unparenthesised cast source, so a cast split over lines
// is missed; a pattern holding a nested brace pair (`{ a: { b }, ip } =
// (meta)`) and a receiver that only picks `meta` (`(c ? meta : m).ip`,
// `(meta ?? m).ip`) are not seen; `ipKey((meta).ip)` is not blanked as keyed, so it is reported
// (a false positive, never a miss).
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
import { PACKAGE_DIR } from '../attacks/package-dir';

const PACKAGES = join(PACKAGE_DIR, '..');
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
  // The test audit sink keeps the address on the row it reads back.
  [
    'auth/src/testing/fakes.ts',
    /\.\.\.\(meta\?\.ip === undefined \? \{\} : \{ ip: meta\.ip \}\),/u,
  ],
  // The lockout keys the address itself (`Throttle.gateLogin`, `loginSucceeded`).
  ['auth/src/flows/login.ts', /core\.throttle\.(gateLogin|loginSucceeded)\(account, meta\.ip,/u],
  [
    'auth/src/flows/password-change.ts',
    /core\.throttle\.(gateLogin|loginSucceeded)\(account, meta\.ip,/u,
  ],
];

/** `meta.ip`, `meta?.ip`, `meta!.ip`, `meta['ip']`, `meta?.["ip"]`, behind any receiver. */
const MEMBER = /\bmeta\s*!?\s*(?:\?\.|\.)\s*ip\b|\bmeta\s*!?\s*(?:\?\.)?\s*\[\s*(['"`])ip\1\s*\]/gu;

/** The same read with the `meta` doubly non-null: `meta!!.ip`, `meta!!['ip']`. The parenthesised and cast receivers are found by `wrappedReads`. */
const MEMBER_WRAPPED = [
  /\bmeta\s*!\s*!\s*(?:!\s*)*(?:\?\.\s*ip\b|\.\s*ip\b|(?:\?\.)?\s*\[\s*(['"`])ip\1\s*\])/gu,
];

/**
 * `ip` destructured from a meta object, or from a parameter typed
 * `RequestMeta` (alone or inside a generic such as `Readonly<RequestMeta>`).
 * A `meta` key of a larger pattern is found by `nestedMetaReads`; a source
 * behind parentheses or a cast, and a type that only mentions `RequestMeta`
 * (qualified, composed), by `wrappedReads`.
 *
 * The three shapes are `{ ...ip... }` followed by a source or a type, and a
 * `meta: { ...ip... }` key with a source or type after the pattern. Each is read
 * by `flatPatternReads`, a scanner that looks at the text between a brace and
 * the next brace once, so the cost is linear in the source: a regex with two
 * `[^{}]*` runs around `\bip\b` is quadratic on a `{` followed by a long run
 * of `ip ` with no closing `}`.
 */
const IP_WORD = /\bip\b/u;

/** What may follow the `}` of a flat pattern: a source that ends in `meta`. */
const SOURCE_TAIL = /\s*=\s*[\w.?!]*\bmeta\b/uy;

/** What may follow the `}` of a flat pattern: a type annotation that is `RequestMeta` or wraps it. */
const TYPE_TAIL = /\s*:\s*(?:[A-Za-z]+<\s*)*RequestMeta\b/uy;

/** What follows the `}` that closes a `meta` pattern: `= value` or a type annotation. */
const META_PATTERN_TAIL = /\}\s*(?:=(?![=>])|:\s*[A-Z])/uy;

/** `meta`, a colon and the `{` that opens its value. */
const META_OPEN = /\bmeta\s*:\s*\{/gu;

/** The index of the first `{` or `}` at or after `from`, or -1. */
function nextBrace(code: string, from: number): number {
  for (let i = from; i < code.length; i += 1) {
    const char = code.charCodeAt(i);

    if (char === 123 || char === 125) return i;
  }

  return -1;
}

/** The index of the `}` that ends the brace-free object opened by the `{` before `from`, when its body has an `ip` word; else -1. */
function flatBodyEnd(code: string, from: number): number {
  const close = nextBrace(code, from);

  return close !== -1 && code.charAt(close) === '}' && IP_WORD.test(code.slice(from, close))
    ? close
    : -1;
}

/** The offsets of every `{ ...ip... }` (no brace inside) that the sticky `tail` matches right after its `}`. */
function flatPatternReads(code: string, tail: RegExp): number[] {
  const offsets: number[] = [];

  for (let open = code.indexOf('{'); open !== -1; open = code.indexOf('{', open + 1)) {
    const close = flatBodyEnd(code, open + 1);

    if (close === -1) continue;

    tail.lastIndex = close + 1;

    if (tail.test(code)) offsets.push(open);
  }

  return offsets;
}

/** The offsets of every `meta: { ...ip... } <no brace, `=` or `;`> }` followed by `= value` or a type annotation. */
function metaPatternReads(code: string): number[] {
  const offsets: number[] = [];

  for (const match of code.matchAll(META_OPEN)) {
    const close = flatBodyEnd(code, match.index + match[0].length);

    if (close === -1) continue;

    let end = close + 1;

    while (end < code.length && !'{}=;'.includes(code.charAt(end))) end += 1;

    META_PATTERN_TAIL.lastIndex = end;

    if (code.charAt(end) === '}' && META_PATTERN_TAIL.test(code)) offsets.push(match.index);
  }

  return offsets;
}

/** Every read of `ip` through a flat destructuring pattern, in one reading of the source. */
const destructuredReads = (code: string): number[] => [
  ...flatPatternReads(code, SOURCE_TAIL),
  ...flatPatternReads(code, TYPE_TAIL),
  ...metaPatternReads(code),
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

interface BracketIndex {
  /** Matching partner index for paired `({[` / `)}]`, and matching `<` for paired `>`, or -1. */
  readonly pair: Int32Array;
  /** Nearest enclosing open bracket before each opener `({[`, or -1. */
  readonly parent: Int32Array;
  /** Outermost `{` reached from each `{` by climbing property values (`:` followed by `{` inside `{`). */
  readonly outer: Int32Array;
  /** Matching `}` for each `{` (tracking `{` and `}` alone, for skipping nested objects), or -1. */
  readonly braceClose: Int32Array;
}

/** Whether `code[index]` is whitespace (fast path for ASCII, Unicode fallback above 127). */
function isWhitespace(code: string, index: number): boolean {
  const ch = code.charCodeAt(index);

  if (ch <= 32) return ch === 32 || ch === 9 || ch === 10 || ch === 13 || ch === 12 || ch === 11;
  if (ch < 128) return false;

  return /\s/u.test(code.charAt(index));
}

/** The exclusive end of `code[0..index)` without trailing whitespace. */
function skipTrailingSpace(code: string, index: number): number {
  let i = index;

  while (i > 0 && isWhitespace(code, i - 1)) i -= 1;

  return i;
}

/** Whether `ch` is a character of a decorator name (`[\w$.]`). */
function isDecoratorChar(ch: number): boolean {
  return (
    (ch >= 48 && ch <= 57) ||
    (ch >= 65 && ch <= 90) ||
    (ch >= 97 && ch <= 122) ||
    ch === 95 ||
    ch === 36 ||
    ch === 46
  );
}

/**
 * Computes every bracket match, enclosing opener, outermost nested object
 * pattern and angle-bracket match in a single forward pass over `code`.
 */
function indexBrackets(code: string): BracketIndex {
  const n = code.length;
  const pair = new Int32Array(n).fill(-1);
  const parent = new Int32Array(n).fill(-1);
  const outer = new Int32Array(n).fill(-1);
  const braceClose = new Int32Array(n).fill(-1);
  const brackets: number[] = [];
  const braces: number[] = [];
  const angles: number[] = [];
  let lastNonSpace = -1;

  for (let i = 0; i < n; i += 1) {
    const ch = code.charCodeAt(i);

    if (ch === 123) {
      const enc = brackets.at(-1) ?? -1;

      parent[i] = enc;

      outer[i] =
        enc !== -1 && code.charCodeAt(enc) === 123 && lastNonSpace === 58 ? (outer[enc] ?? i) : i;

      brackets.push(i);
      braces.push(i);
    } else if (ch === 40 || ch === 91) {
      parent[i] = brackets.at(-1) ?? -1;
      brackets.push(i);
    } else if (ch === 125) {
      const open = brackets.pop();

      if (open !== undefined) {
        pair[open] = i;
        pair[i] = open;
      }

      const openBrace = braces.pop();

      if (openBrace !== undefined) braceClose[openBrace] = i;
    } else if (ch === 41 || ch === 93) {
      const open = brackets.pop();

      if (open !== undefined) {
        pair[open] = i;
        pair[i] = open;
      }
    } else if (ch === 60) {
      angles.push(i);
    } else if (ch === 62) {
      const openAngle = angles.pop();

      if (openAngle !== undefined) pair[i] = openAngle;
    }

    if (!isWhitespace(code, i)) lastNonSpace = ch;
  }

  return { pair, parent, outer, braceClose };
}

/** The exclusive end of `code[0..end)` without the decorators (`@Req()`, `@Inject<Foo>(X)`, `@Body`) at its end. */
function withoutDecoratorsEnd(code: string, end: number, pair: Int32Array): number {
  let rest = end;

  for (;;) {
    let cursor = rest;

    if (cursor > 0 && code.charCodeAt(cursor - 1) === 41) {
      const open = pair[cursor - 1] ?? -1;

      if (open === -1) return rest;

      cursor = open;
    }

    if (cursor > 0 && code.charCodeAt(cursor - 1) === 62) {
      const openAngle = pair[cursor - 1] ?? -1;

      if (openAngle !== -1) cursor = openAngle;
    }

    let start = cursor;

    while (start > 0 && isDecoratorChar(code.charCodeAt(start - 1))) start -= 1;

    if (start === cursor || start === 0 || code.charCodeAt(start - 1) !== 64) return rest;

    rest = skipTrailingSpace(code, start - 1);
  }
}

const HEAD_PATTERN_PREFIX = /(?:[(,]|\b(?:const|let|var))$/u;
const TAIL_ASSIGN_OR_LOOP = /\s*(?:=(?![=>])|(?:of|in)\b)/uy;
const TAIL_TYPE = /\s*:\s*(?:[A-Z{]|readonly\b)/uy;
const TAIL_PARAM_END = /\s*[),]/uy;
const TAIL_FN_BODY = /\s*(?::[^;{}=]*)?(?:=>|\{)/uy;
const TAIL_CLOSE_BRACKET = /\s*\]/uy;

function testAt(pattern: RegExp, code: string, index: number): boolean {
  pattern.lastIndex = index;

  return pattern.test(code);
}

/**
 * Whether the object between `open` and `close` is a destructuring pattern or a
 * parameter list entry (not a literal): it follows `const`, `let`, `var`, `(` or
 * `,`, and is followed by `=`, `of`/`in`, a type annotation, or a `)` or `,`
 * that ends the parameters of an arrow function or a function.
 */
function isPattern(
  code: string,
  open: number,
  close: number,
  index: BracketIndex,
  fnBodyCache: Map<number, boolean>,
): boolean {
  const headEnd = withoutDecoratorsEnd(code, skipTrailingSpace(code, open), index.pair);

  if (!HEAD_PATTERN_PREFIX.test(code.slice(Math.max(0, headEnd - 6), headEnd))) return false;

  const after = close + 1;

  if (testAt(TAIL_ASSIGN_OR_LOOP, code, after)) return true;
  if (testAt(TAIL_TYPE, code, after)) return true;
  if (!testAt(TAIL_PARAM_END, code, after)) return false;

  const paren = index.parent[open] ?? -1;
  const end = paren === -1 ? -1 : (index.pair[paren] ?? -1);

  if (end === -1) return false;

  const cached = fnBodyCache.get(end);

  if (cached !== undefined) return cached;

  const result = testAt(TAIL_FN_BODY, code, end + 1);

  fnBodyCache.set(end, result);

  return result;
}

/** The offsets of `ip` read through a `meta` key of a destructuring pattern. */
function nestedMetaReads(code: string, raw: string): number[] {
  const matches = [...raw.matchAll(META_KEY)];

  if (matches.length === 0) return [];

  const index = indexBrackets(code);
  const patternCache = new Map<number, boolean>();
  const fnBodyCache = new Map<number, boolean>();
  const offsets: number[] = [];

  // The key is looked up in the text that still has its strings (`'meta'`), the
  // structure in the copy with them blanked; the offsets are the same.
  for (const match of matches) {
    const inner = match.index + match[0].length - 1;
    const innerEnd = code.charCodeAt(inner) === 123 ? (index.pair[inner] ?? -1) : -1;

    if (innerEnd === -1) continue;

    // Keys of the nested object itself, not of objects inside it. They are read
    // from the text that still has its strings, so 'ip' and ['ip'] count too.
    let level = 0;
    let keys = '';
    let segStart = inner + 1;

    for (let i = inner + 1; i < innerEnd; i += 1) {
      const ch = code.charCodeAt(i);

      if (ch === 123) {
        if (level === 0) {
          if (i > segStart) keys += raw.slice(segStart, i);

          const closeBrace = index.braceClose[i] ?? -1;

          if (closeBrace !== -1 && closeBrace < innerEnd) {
            i = closeBrace;
            segStart = i + 1;
            continue;
          }

          segStart = innerEnd;
          break;
        }

        level += 1;

        if (level === 0) segStart = i + 1;
      } else if (ch === 125) {
        if (level === 0 && i > segStart) keys += raw.slice(segStart, i);

        level -= 1;

        if (level === 0) segStart = i + 1;
      }
    }

    if (level === 0 && innerEnd > segStart) keys += raw.slice(segStart, innerEnd);
    if (!IP_WORD.test(keys)) continue;

    const immediate = index.parent[inner] ?? -1;

    if (immediate === -1 || code.charCodeAt(immediate) !== 123) continue;

    const root = index.outer[immediate] ?? immediate;
    let isMetaPattern = patternCache.get(root);

    if (isMetaPattern === undefined) {
      let open = root;
      let close = index.pair[open] ?? -1;

      // An array pattern around it (`[{ meta: { ip } }] = rows`): judge the array.
      while (close !== -1 && testAt(TAIL_CLOSE_BRACKET, code, close + 1)) {
        const bracket = index.parent[open] ?? -1;

        if (bracket === -1 || code.charCodeAt(bracket) !== 91) break;

        open = bracket;
        close = index.pair[bracket] ?? -1;
      }

      isMetaPattern = close !== -1 && isPattern(code, open, close, index, fnBodyCache);
      patternCache.set(root, isMetaPattern);
    }

    if (isMetaPattern) offsets.push(match.index);
  }

  return offsets;
}

/** How far the wrapped-read scanners look from the token they start at: every scan is bounded, so the cost is linear in the source. */
const SPAN = 160;

/** The `(` that matches the `)` at `close`, looking back at most `SPAN` characters, or -1. */
function openingParen(code: string, close: number): number {
  let depth = 0;

  for (let i = close; i >= 0 && i > close - SPAN; i -= 1) {
    const char = code.charAt(i);

    if (char === ')') depth += 1;
    else if (char === '(') {
      depth -= 1;

      if (depth === 0) return i;
    }
  }

  return -1;
}

/** The `{` of the flat (brace-free) pattern that ends at the `}` at `close`, or -1. */
function openingBrace(code: string, close: number): number {
  for (let i = close - 1; i >= 0 && i > close - SPAN; i -= 1) {
    const char = code.charAt(i);

    if (char === '{') return i;
    if (char === '}') return -1;
  }

  return -1;
}

/**
 * The expression or type that starts at `from`: up to the `,`, `;`, `=` (not
 * `=>`), line break or closer that ends it at its own level, and never past
 * `SPAN` characters. Brackets count as openers, `<` too (a comparison only makes
 * it read further, which finds more).
 */
function operandText(code: string, from: number, lineEnds: boolean, limit = from + SPAN): string {
  let depth = 0;
  let started = false;

  for (let i = from; i < code.length && i < limit; i += 1) {
    const char = code.charCodeAt(i);

    // Character codes: this loop runs for every candidate token, so it avoids string work.
    if (char === 61 && code.charCodeAt(i + 1) === 62)
      i += 1; // `=>`
    else if (char === 60 || char === 40 || char === 91 || char === 123)
      depth += 1; // < ( [ {
    else if (char === 62 || char === 41 || char === 93 || char === 125) {
      // > ) ] }
      depth -= 1;

      if (depth < 0) return code.slice(from, i);
    } else if (depth === 0 && (char === 44 || char === 59 || char === 61)) {
      return code.slice(from, i); // , ; =
    } else if (depth === 0 && lineEnds && char === 10 && started) {
      return code.slice(from, i);
    }

    if (char > 32) started = true;
  }

  return code.slice(from, limit);
}

const REQUEST_META = /\bRequestMeta\b/u;

/** Whether the expression is cast to a type that mentions `RequestMeta`: `<T>x`, `x as T`, `x satisfies T`. */
function castsToRequestMeta(text: string): boolean {
  const angle = /^\s*</u.exec(text);

  if (angle) {
    let depth = 0;

    for (let i = angle[0].length - 1; i < text.length; i += 1) {
      if (text.charAt(i) === '<') depth += 1;
      else if (text.charAt(i) === '>') {
        depth -= 1;

        if (depth === 0) {
          if (REQUEST_META.test(text.slice(0, i))) return true;

          break;
        }
      }
    }
  }

  let depth = 0;

  for (let i = 0; i < text.length; i += 1) {
    const char = text.charAt(i);

    if ('([{'.includes(char)) depth += 1;
    else if (')]}'.includes(char)) depth -= 1;
    else if (depth === 0 && /\s/u.test(char)) {
      const keyword = /^\s+(?:as|satisfies)(?=[\s(])/u.exec(text.slice(i));

      if (keyword && REQUEST_META.test(text.slice(i + keyword[0].length))) return true;
    }
  }

  return false;
}

/** Whether the expression is `meta` (also behind a receiver, `!`s or any number of parentheses) or a cast to `RequestMeta`. */
function isMetaOrCast(text: string): boolean {
  let rest = text.trim();

  for (;;) {
    rest = rest.replace(/(?:!\s*)+$/u, '').trimEnd();

    if (!rest.endsWith(')')) break;

    const open = openingParen(rest, rest.length - 1);

    if (open !== 0) break;

    rest = rest.slice(1, -1).trim();
  }

  return /(?:^|[^\w$])meta$/u.test(rest) || castsToRequestMeta(rest);
}

/** The words after which a `(` opens a parenthesised expression, not the arguments of a call. */
const BEFORE_PAREN =
  /(?:^|[^\w$.])(?:return|await|typeof|void|yield|case|in|of|throw|delete|new|else|do|instanceof|default)$/u;

/** A `)` followed by `.ip`, `?.ip`, `['ip']`, with any `!` between. */
const CLOSE_THEN_IP = /\)\s*(?:!\s*)*(?:(?:\?\.|\.)\s*ip\b|(?:\?\.)?\s*\[\s*(['"`])ip\1\s*\])/gu;

/** A `}` followed by `=` (not `==` or `=>`) or `:`. */
const CLOSE_THEN_TYPE_OR_VALUE = /\}\s*(?:=(?![=>])|:)/gu;

/**
 * The offsets of the reads the plain patterns cannot see, found by looking back
 * or forward a bounded distance from a token: a parenthesised receiver
 * (`(meta).ip`, `((meta))!.ip`, `(x as RequestMeta).ip`, `(<RequestMeta>x).ip`),
 * and `ip` destructured from `meta` behind parentheses, or from a cast to
 * `RequestMeta`, or from a parameter whose type mentions `RequestMeta`.
 */
function wrappedReads(code: string): number[] {
  const offsets: number[] = [];

  // Every read needs a `meta` or `RequestMeta` within reach, so a token with none
  // near it is skipped without a scan.
  const mentions = [...code.matchAll(/[mM]eta\b/gu)].map((match) => match.index);
  const requests = [...code.matchAll(/\bRequestMeta\b/gu)].map((match) => match.index);

  /** The first of the sorted `positions` at or after `from`, or Infinity. */
  const firstFrom = (positions: readonly number[], from: number): number => {
    let low = 0;
    let high = positions.length;

    while (low < high) {
      const mid = (low + high) >> 1;

      if ((positions[mid] ?? 0) < from) low = mid + 1;
      else high = mid;
    }

    return positions[low] ?? Infinity;
  };

  const mentioned = (from: number, to: number): boolean => firstFrom(mentions, from) < to;

  for (const match of code.matchAll(CLOSE_THEN_IP)) {
    const open = openingParen(code, match.index);

    if (open === -1 || !mentioned(open, match.index)) continue;

    const head = code.slice(Math.max(0, open - 12), open).trimEnd();

    // `parse(meta).ip` is a call, not a read of `meta`.
    if (/[\w$)\]]$/u.test(head) && !BEFORE_PAREN.test(head)) continue;

    if (isMetaOrCast(code.slice(open + 1, match.index))) offsets.push(open);
  }

  for (const match of code.matchAll(CLOSE_THEN_TYPE_OR_VALUE)) {
    const open = openingBrace(code, match.index);

    if (open === -1 || !/\bip\b/u.test(code.slice(open, match.index))) continue;

    const from = match.index + match[0].length;
    const typed = match[0].endsWith(':');

    if (!mentioned(from, from + SPAN)) continue;

    // A type is read only as far as the first `RequestMeta` after it: if the
    // scan gets there before the type ends, the type mentions it.
    const request = firstFrom(requests, from);

    if (typed && request >= from + SPAN) continue;

    const operand = operandText(
      code,
      from,
      !typed,
      typed ? request + 'RequestMeta'.length : from + SPAN,
    );

    if (typed ? REQUEST_META.test(operand) : isMetaOrCast(operand)) offsets.push(open);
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

  // The offset each line starts at, computed once: a line is found by a binary
  // search, so a file with many hits costs O(n + hits * log lines).
  const starts = [0];

  for (let i = 0; i < source.length; i += 1) if (source.charCodeAt(i) === 10) starts.push(i + 1);

  const found = new Map<number, Read>();

  for (const offset of offsets) {
    let low = 0;
    let high = starts.length - 1;

    while (low < high) {
      const mid = (low + high + 1) >> 1;

      if ((starts[mid] ?? 0) <= offset) low = mid;
      else high = mid - 1;
    }

    const line = low + 1;

    if (!found.has(line)) found.set(line, { file, line, text: lines[line - 1] ?? '' });
  }

  return [...found.values()].sort((a, b) => a.line - b.line);
}

/** Every unkeyed read of a request IP in one file's source. */
export function rawReads(file: string, source: string): Read[] {
  const offsets = readings(source).flatMap((code) => {
    const unkeyed = withoutKeyed(code, file);

    return [
      ...[MEMBER, ...MEMBER_WRAPPED].flatMap((pattern) =>
        [...unkeyed.matchAll(pattern)].map((match) => match.index),
      ),
      ...destructuredReads(unkeyed),
      ...wrappedReads(unkeyed),
    ];
  });

  const lexed = withoutComments(source);
  const blanked = withoutComments(source, true);

  return onLines(file, source, [
    ...offsets,
    // A third reading with the strings blanked, so a bracket inside a string
    // does not throw the parenthesis scans off.
    ...wrappedReads(withoutKeyed(blanked, file)),
    ...nestedMetaReads(blanked, lexed),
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
    ['a read at the start of a statement', '(meta).ip;'],
    ['a read at the start of a later statement', 'a();\n(meta).ip;'],
    ['a read after a block', 'if (a) {}\n(meta).ip;'],
    ['a read after typeof', 'const t = typeof (meta).ip;'],
    ['a read after void', 'void (meta).ip;'],
    ['a read after yield', 'function* g() { yield (meta).ip; }'],
    ['a read after case', 'switch (a) { case (meta).ip: break; }'],
    ['a read after throw', 'throw (meta).ip;'],
    ['a read after delete', 'delete (meta).ip;'],
    ['a read after instanceof', 'const t = a instanceof (meta).ip;'],
    ['a read after do', 'do (meta).ip; while (a);'],
    ['a read after in', 'const t = k in (meta).ip;'],
    ['a read after of', 'for (const k of (meta).ip) {}'],
    ['a cast read at the start of a statement', '(x as RequestMeta).ip;'],
    [
      'a type annotation with a RequestMeta 152 characters after the colon',
      `function key({ ip }: X |${' '.repeat(148)}RequestMeta) {}`,
    ],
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
    ['a doubled parenthesised receiver', "await core.rateLimit('d', ((meta)).ip, meta);"],
    ['a spaced doubled parenthesised receiver', "await core.rateLimit('d', ( (meta) ).ip, meta);"],
    [
      'a tripled parenthesised non-null receiver',
      "await core.rateLimit('d', (((meta)))!.ip, meta);",
    ],
    ['a doubled parenthesised cast', "await core.rateLimit('d', ((x as RequestMeta)).ip, meta);"],
    ['a cast of a parenthesised value', "await core.rateLimit('d', (<RequestMeta>(x)).ip, meta);"],
    ['a read after else', 'if (a) {} else (meta).ip;'],
    ['a read after new', 'const a = new (meta).ip();'],
    ['a receiver with a bracket key', "await core.rateLimit('d', (input['a'].meta).ip, meta);"],
    ['a call result cast with as', "await core.rateLimit('d', (foo() as RequestMeta).ip, meta);"],
    [
      'a call result cast with an angle bracket',
      "await core.rateLimit('d', (<RequestMeta>getMeta()).ip, meta);",
    ],
    ['a satisfies read', "await core.rateLimit('d', (x satisfies RequestMeta).ip, meta);"],
    ['a destructure of a satisfies', 'const { ip } = x satisfies RequestMeta;'],
    ['a destructure of a call result cast', 'const { ip } = foo() as RequestMeta;'],
    ['a destructure of an index cast', 'const { ip } = obj[k] as RequestMeta;'],
    ['a destructure of a parenthesised cast', 'const { ip } = (x) as RequestMeta;'],
    ['a destructure of an awaited cast', 'const { ip } = (await get()) as RequestMeta;'],
    ['a destructure of a double cast', 'const { ip } = (<any>x) as RequestMeta;'],
    ['a destructure of a doubly parenthesised meta', 'const { ip } = ((input.meta));'],
    [
      'a destructure of a cast to a qualified type',
      'const { ip } = foo() as Readonly<Types.RequestMeta>;',
    ],
    ['a destructure of a cast without a semicolon', 'const { ip } = foo() as RequestMeta\nrun();'],
    ['an angle cast followed by an as cast', 'const a = (<any>x as RequestMeta).ip;'],
    ['an angle cast followed by satisfies', 'const a = (<unknown>x satisfies RequestMeta).ip;'],
    ['a destructure of an angle cast then as', 'const { ip } = <any>x as RequestMeta;'],
    [
      'a destructure of an angle cast then a qualified as',
      'const { ip } = <unknown> x as Types.RequestMeta;',
    ],
    ['a string holding a parenthesis in a cast', "const a = (f(')') as RequestMeta).ip;"],
    [
      'a string holding a brace before a destructure',
      "const s = '{'; const { ip } = f('}') as RequestMeta;",
    ],
    ['a double as cast', 'const a = (x as unknown as RequestMeta).ip;'],
    ['an as cast without a space', 'const a = (x as(RequestMeta)).ip;'],
    ['a read after export default', 'export default (meta).ip;'],
    [
      'a keyed read with a parenthesised receiver (fails closed)',
      'limit(core.throttle.ipKey((meta).ip));',
    ],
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
    [
      'a type annotation with a RequestMeta 153 characters after the colon (the stated limit)',
      `function key({ ip }: X |${' '.repeat(149)}RequestMeta) {}`,
    ],
    [
      'a type annotation that ends before a later RequestMeta',
      'function key({ ip }: A, b: RequestMeta) {}',
    ],
    ['a type annotation that ends at an equals sign', 'const { ip }: A = x as RequestMeta;'],
  ])('leaves %s alone', (_, source) => {
    expect(caught(source)).toBe(0);
  });

  // Every wrapped-read scan is bounded: adversarial inputs of 200 KB finish in
  // seconds, where a catastrophic pattern does not finish in minutes.
  it.each([
    ['unbalanced casts', '(', 'x as RequestMeta as y ', ''],
    ['unbalanced angle casts', '(', '<RequestMeta> ', ''],
    ['many open parentheses', '', '(x as RequestMeta b ', ''],
    ['typed patterns without a type', '', '{ip}: ', ''],
    ['typed patterns that open a block', '', '{ ip }: { ', ''],
    ['patterns with a nested source', '', '{ ip } = (((((( ', ''],
    ['patterns with comparison openers', '{ ip } = ', '<RequestMeta ', ''],
    ['rows of casts', '', '{ meta: input.a as RequestMeta },\n', ''],
    ['non-null runs', 'meta', '! ', ''],
    ['a long run of spaces', '(', ' ', 'meta).ip'],
    ['close parentheses', '', ')!.', ''],
    ['close braces', '', '} =', ''],
    ['typed patterns with a mention in reach', '', '{ip}: Meta ', ''],
    ['patterns with a mention in reach', '', '{ ip } = ((((((meta ', ''],
    ['casts with a mention in reach', '', '(x as Meta ', ''],
  ])(
    'reads %s in linear time',
    (_, head, unit, tail) => {
      const text = head + unit.repeat(Math.ceil(200_000 / unit.length)) + tail;
      const started = performance.now();

      rawReads(door, text);

      expect(performance.now() - started).toBeLessThan(5000);
    },
    20_000,
  );

  // The flat and nested destructuring patterns and the line mapping. Before they
  // were scanned in one pass, a `{` followed by a run of `ip ` took about 12 s
  // at 100 KB, `{meta:{ip}}=a ` repeated took about 5.7 s at 100 KB, and a single
  // line of hits took seconds to map to lines (about 2 s at 1 MB). The limit is
  // relative: a run may take at most 12 times a run over the same amount of
  // ordinary code, plus a second, so a slow CI machine does not fail it while a
  // quadratic scan (hundreds of times slower at these sizes) always does.
  it.each([
    ['a brace and a long run of ip', 200_000, '{', 'ip ', ''],
    ['a meta key and a long run of ip', 200_000, 'meta: {', ' ip', ''],
    ['a brace, a long run of ip and a type colon', 200_000, '{', 'ip ', '}: '],
    ['a brace, a long run of ip and a source', 200_000, '{', 'ip ', '} = '],
    ['one line of destructures of meta', 2_000_000, '', '{ip}=meta ', ''],
    ['one line of typed destructures', 2_000_000, '', '{ip}: RequestMeta ', ''],
    ['one line of member reads', 2_000_000, '', 'meta.ip ', ''],
    ['one line of nested meta destructures', 1_000_000, '', '{meta:{ip}}=a ', ''],
  ])(
    'reads %s in linear time',
    (_, size, head, unit, tail) => {
      const timed = (text: string): number => {
        const started = performance.now();

        rawReads(door, text);

        return performance.now() - started;
      };

      const filler = 'const total = first + second;\n';
      const baseline = timed(filler.repeat(Math.ceil(size / filler.length)));
      const shaped = timed(head + unit.repeat(Math.ceil(size / unit.length)) + tail);

      expect(shaped).toBeLessThan(baseline * 12 + 1000);
    },
    120_000,
  );

  it('allows the rateLimitIpKey fallback only in auth-trpc', () => {
    const fallback = 'return throttle.ipKey ? throttle.ipKey(meta.ip) : rateLimitIpKey(meta.ip);';

    expect(caught(fallback, FALLBACK)).toBe(0);
    expect(caught(fallback)).toBe(1);
    expect(keyCalls(door, 'rateLimitIpKey(address, 48);')).toHaveLength(1);
    expect(keyCalls(door, 'export function rateLimitIpKey(ip: string) {}')).toHaveLength(0);
  });
});
