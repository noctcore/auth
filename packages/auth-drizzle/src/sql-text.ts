/**
 * Splits a migration's SQL text into statements in one left-to-right pass,
 * following PostgreSQL's rules for comments, strings, quoted names and
 * dollar quotes, so a statement cannot hide inside a comment and a `;` or
 * `--` inside a string or name does not end one. What it gives back is for
 * the migration check to match names in, not a parse:
 *
 * - `--` comments run to the end of the line; a `-->` comment at the start
 *   of a line (drizzle-kit's statement breakpoint) also ends a statement;
 * - `/* ... *\/` comments nest, as in PostgreSQL;
 * - `'...'` strings end at a quote that is not doubled (`''`), and an
 *   `E'...'` string also skips a backslash escape; a string becomes `''`,
 *   so SQL held in a string (`EXECUTE '...'`, a single-quoted `DO` or
 *   function body) is not read here: the check refuses those bodies instead.
 *   What a statement's strings held is given back on the side (`literals`),
 *   for the few checks that look inside them. A plain string with a
 *   backslash right before a quote stops the pass: with
 *   `standard_conforming_strings` off PostgreSQL would end it elsewhere;
 * - `"..."` names end at a quote that is not doubled; the name is kept as it
 *   is written, in its quotes and with a space on each side, so it is a token
 *   of its own that can neither join the words around it nor pass for a
 *   keyword, and with a NUL in place of any space, dot, comma, parenthesis,
 *   `*`, `;`, `=` or quote in it, so it cannot pass for several words either.
 *   A `U&"..."` name is not decoded: it stops the pass, and the check refuses
 *   the file;
 * - text outside quotes is lowercased (PostgreSQL folds unquoted names);
 * - `$tag$ ... $tag$` (or `$$ ... $$`) is code only right after `DO` (or
 *   `DO LANGUAGE name`) or `AS` (a function or procedure body): it is read as
 *   SQL of its own, so a DROP inside a `DO` block or a function body is seen
 *   too. Anywhere else it is a string constant and becomes `''`. A tag is
 *   named like an unquoted identifier, non-ASCII letters included;
 * - `;` ends a statement anywhere else.
 *
 * Every step moves forward and each character is read once per level of
 * dollar quoting, so the pass is linear in the text. A comment, string, name
 * or dollar quote that never closes stops the pass, since the rest of the
 * file cannot be split safely, and so do code bodies nested more than three
 * deep.
 */

export interface SqlText {
  /** The statements: comments removed, strings emptied, quoted names spaced, the rest lowercased. */
  readonly statements: string[];
  /** What the strings of each statement held, joined by newlines: one entry per statement. */
  readonly literals: string[];
  /** The statements read inside code bodies (a `DO` block, a function), at any depth. */
  readonly bodyStatements: string[];
  /** What the strings of each body statement held, as `literals`. */
  readonly bodyLiterals: string[];
  /** What never closed, when the pass had to stop: `a block comment`, `a string`, and so on. */
  readonly unclosed?: string;
  /** Set when code bodies nest deeper than the pass reads: the rest is not read either. */
  readonly tooDeep?: true;
  /** Set when a `U&"..."` name stopped the pass: it is not decoded, so the rest is not read. */
  readonly unicodeName?: true;
  /** Set when a plain string with a backslash before a quote stopped the pass. */
  readonly backslashQuote?: true;
}

/** Code bodies inside bodies are read this deep; a deeper one stops the pass. */
const MAX_DEPTH = 3;

// PostgreSQL names a tag like an identifier: a letter (any byte above 127
// counts as one, so every non-ASCII character does), an underscore, then
// digits too. A `$` right after an identifier character is part of that
// identifier, never a tag.
const DOLLAR_TAG = /\$(?:[A-Za-z_\u0080-\u{10FFFF}][\w\u0080-\u{10FFFF}]*)?\$/uy;
const WORD_CHAR = /[\w$\u0080-\u{10FFFF}]/u;

/** What comes right before a dollar quote that makes it a code body. */
const CODE_BEFORE = /(?:^|[^\w$"])(?:do|as|do\s+language\s+[^\s()]+)\s*$/u;

/**
 * What would split a quoted name into several words or a qualified name
 * (`"x on users"`, `"public.users"`): written as `QUOTED_SEPARATOR` instead,
 * so the name stays one token. PostgreSQL allows no NUL in a name.
 */
const NAME_SEPARATORS = /[\s.,()*;="]/gu;

export const QUOTED_SEPARATOR = '\u0000';

/** How much of the text just before a dollar quote decides whether it is code. */
const CONTEXT = 120;

/** Where a block comment opened at `start` ends (just past its last `*\/`), or -1. */
function blockCommentEnd(text: string, start: number): number {
  let depth = 1;
  let at = start + 2;

  while (at < text.length) {
    if (text.startsWith('/*', at)) {
      depth++;
      at += 2;
    } else if (text.startsWith('*/', at)) {
      depth--;
      at += 2;

      if (depth === 0) return at;
    } else at++;
  }

  return -1;
}

/**
 * Where a string opened at `start` ends (just past its closing quote), or
 * null, and whether a plain string has a backslash right before a quote.
 */
function stringEnd(text: string, start: number): { end: number; backslashQuote: boolean } | null {
  const prefix = text[start - 1] ?? '';
  const escapes = (prefix === 'E' || prefix === 'e') && !WORD_CHAR.test(text[start - 2] ?? '');
  let backslashQuote = false;

  for (let at = start + 1; at < text.length; at++) {
    const char = text[at];

    if (escapes && char === '\\') at++;
    else if (char === "'") {
      // Only a plain string: in an E string the escapes were skipped above.
      if (!escapes && text[at - 1] === '\\') backslashQuote = true;

      if (text[at + 1] !== "'") return { end: at + 1, backslashQuote };

      at++;
    }
  }

  return null;
}

/** The name quoted at `start` and where it ends (just past its closing quote), or null. */
function quotedName(text: string, start: number): { name: string; end: number } | null {
  let name = '';
  let from = start + 1;

  for (let at = from; at < text.length; at++) {
    if (text[at] !== '"') continue;

    name += text.slice(from, at);

    if (text[at + 1] !== '"') return { name, end: at + 1 };

    name += '"';
    at++;
    from = at + 1;
  }

  return null;
}

/** True when the quote at `start` opens a `U&"..."` name. */
function isUnicodeName(text: string, start: number): boolean {
  return (
    text[start - 1] === '&' &&
    (text[start - 2] === 'u' || text[start - 2] === 'U') &&
    !WORD_CHAR.test(text[start - 3] ?? '')
  );
}

/** The dollar quote tag at `start` (`$$` or `$name$`), or null when there is none. */
function dollarTag(text: string, start: number): string | null {
  if (WORD_CHAR.test(text[start - 1] ?? '')) return null;

  DOLLAR_TAG.lastIndex = start;

  return DOLLAR_TAG.exec(text)?.[0] ?? null;
}

/** The statements of `text` (see the module comment). */
export function readSql(text: string, depth = 0): SqlText {
  const statements: string[] = [];
  const literals: string[] = [];
  const bodyStatements: string[] = [];
  const bodyLiterals: string[] = [];
  let parts: string[] = [];
  let held: string[] = [];
  // The last few characters written, to tell a code body from a string.
  let recent = '';
  let plainFrom = 0;
  let lineStart = true;
  let at = 0;

  const write = (part: string) => {
    parts.push(part);
    recent = (recent + part).slice(-CONTEXT);
  };

  const flushPlain = (to: number) => {
    if (to > plainFrom) write(text.slice(plainFrom, to).toLowerCase());
  };

  const endStatement = () => {
    statements.push(parts.join(''));
    literals.push(held.join('\n'));
    parts = [];
    held = [];
    recent = '';
  };

  const stop = (
    end: Pick<SqlText, 'unclosed' | 'tooDeep' | 'unicodeName' | 'backslashQuote'>,
  ): SqlText => {
    flushPlain(at);
    endStatement();

    return { statements, literals, bodyStatements, bodyLiterals, ...end };
  };

  while (at < text.length) {
    const char = text[at] ?? '';
    let skipTo = -1;

    if (text.startsWith('--', at)) {
      flushPlain(at);

      if (lineStart && text.startsWith('-->', at)) endStatement();

      const newline = text.indexOf('\n', at);

      write(' ');
      skipTo = newline === -1 ? text.length : newline;
    } else if (text.startsWith('/*', at)) {
      flushPlain(at);

      const end = blockCommentEnd(text, at);

      if (end === -1) return stop({ unclosed: 'a block comment' });

      write(' ');
      skipTo = end;
    } else if (char === "'") {
      flushPlain(at);

      const string = stringEnd(text, at);

      if (!string) return stop({ unclosed: 'a string' });

      if (string.backslashQuote) return stop({ backslashQuote: true });

      held.push(text.slice(at + 1, string.end - 1));
      write("''");
      skipTo = string.end;
    } else if (char === '"') {
      flushPlain(at);

      if (isUnicodeName(text, at)) return stop({ unicodeName: true });

      const quoted = quotedName(text, at);

      if (!quoted) return stop({ unclosed: 'a quoted name' });

      write(` "${quoted.name.replace(NAME_SEPARATORS, QUOTED_SEPARATOR)}" `);
      skipTo = quoted.end;
    } else if (char === '$') {
      const tag = dollarTag(text, at);

      if (tag) {
        flushPlain(at);

        const close = text.indexOf(tag, at + tag.length);

        if (close === -1) return stop({ unclosed: 'a dollar-quoted string or body' });

        if (CODE_BEFORE.test(recent)) {
          if (depth >= MAX_DEPTH) return stop({ tooDeep: true });

          const inner = readSql(text.slice(at + tag.length, close), depth + 1);

          bodyStatements.push(...inner.statements, ...inner.bodyStatements);
          bodyLiterals.push(...inner.literals, ...inner.bodyLiterals);

          if (inner.tooDeep) return stop({ tooDeep: true });

          if (inner.unicodeName) return stop({ unicodeName: true });

          if (inner.backslashQuote) return stop({ backslashQuote: true });

          if (inner.unclosed) return stop({ unclosed: `${inner.unclosed} inside a code body` });

          write(' $$ ');
        } else {
          held.push(text.slice(at + tag.length, close));
          write("''");
        }

        skipTo = close + tag.length;
      }
    } else if (char === ';') {
      flushPlain(at);
      endStatement();
      skipTo = at + 1;
    }

    if (skipTo === -1) {
      if (char === '\n') lineStart = true;
      else if (char.trim() !== '') lineStart = false;

      at++;
    } else {
      lineStart = false;
      at = skipTo;
      plainFrom = skipTo;
    }
  }

  flushPlain(at);
  endStatement();

  return { statements, literals, bodyStatements, bodyLiterals };
}
