/**
 * Splits a migration's SQL text into statements in one left-to-right pass,
 * following PostgreSQL's rules for comments, strings, quoted names and
 * dollar quotes, so a statement cannot hide inside a comment and a `;` or
 * `--` inside a string or name does not end one:
 *
 * - `--` comments run to the end of the line; a `-->` comment at the start
 *   of a line (drizzle-kit's statement breakpoint) also ends a statement;
 * - `/* ... *\/` comments nest, as in PostgreSQL;
 * - `'...'` strings end at a quote that is not doubled (`''`), and an
 *   `E'...'` string also skips a backslash escape; a string becomes `''`,
 *   so SQL held in a string (`EXECUTE '...'`, a single-quoted `DO` or
 *   function body) is not read here: the migration check refuses those
 *   bodies instead;
 * - `"..."` names end at a quote that is not doubled; the name is kept
 *   without its quotes;
 * - `$tag$ ... $tag$` (or `$$ ... $$`) bodies are read as SQL of their own,
 *   so a DROP inside a `DO` block or a function body is seen too; a tag is
 *   named like an unquoted identifier, non-ASCII letters included;
 * - `;` ends a statement anywhere else.
 *
 * Every step moves forward and each character is read once per level of
 * dollar quoting, so the pass is linear in the text. A comment, string, name
 * or dollar body that never closes stops the pass: the rest of the file
 * cannot be read safely (PostgreSQL refuses such a file too), and the check
 * reports it instead of guessing. So do bodies nested more than three deep.
 */

export interface SqlText {
  /** The statements, comments removed, strings emptied, names unquoted; not yet normalised. */
  readonly statements: string[];
  /** The statements read inside dollar-quoted bodies (a `DO` block, a function), at any depth. */
  readonly bodyStatements: string[];
  /** What never closed, when the pass had to stop: `a block comment`, `a string`, and so on. */
  readonly unclosed?: string;
  /** Set when dollar-quoted bodies nest deeper than the pass reads: the rest is not read either. */
  readonly tooDeep?: true;
}

/** Dollar-quoted bodies inside bodies are read this deep; a deeper one stops the pass. */
const MAX_DEPTH = 3;

// PostgreSQL names a tag like an identifier: a letter (any byte above 127
// counts as one, so every non-ASCII character does), an underscore, then
// digits too. A `$` right after an identifier character is part of that
// identifier, never a tag.
const DOLLAR_TAG = /\$(?:[A-Za-z_\u0080-\u{10FFFF}][\w\u0080-\u{10FFFF}]*)?\$/uy;
const WORD_CHAR = /[\w$\u0080-\u{10FFFF}]/u;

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

/** Where a string opened at `start` ends (just past its closing quote), or -1. */
function stringEnd(text: string, start: number): number {
  const prefix = text[start - 1] ?? '';
  const escapes = (prefix === 'E' || prefix === 'e') && !WORD_CHAR.test(text[start - 2] ?? '');

  for (let at = start + 1; at < text.length; at++) {
    const char = text[at];

    if (escapes && char === '\\') at++;
    else if (char === "'") {
      if (text[at + 1] !== "'") return at + 1;

      at++;
    }
  }

  return -1;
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

/** The dollar quote tag at `start` (`$$` or `$name$`), or null when there is none. */
function dollarTag(text: string, start: number): string | null {
  if (WORD_CHAR.test(text[start - 1] ?? '')) return null;

  DOLLAR_TAG.lastIndex = start;

  return DOLLAR_TAG.exec(text)?.[0] ?? null;
}

/** The statements of `text` (see the module comment). */
export function readSql(text: string, depth = 0): SqlText {
  const statements: string[] = [];
  const bodyStatements: string[] = [];
  let parts: string[] = [];
  let plainFrom = 0;
  let lineStart = true;
  let at = 0;

  const flushPlain = (to: number) => {
    if (to > plainFrom) parts.push(text.slice(plainFrom, to));
  };

  const endStatement = () => {
    statements.push(parts.join(''));
    parts = [];
  };

  const stop = (unclosed: string | null): SqlText => {
    flushPlain(at);
    endStatement();

    return unclosed === null
      ? { statements, bodyStatements, tooDeep: true }
      : { statements, bodyStatements, unclosed };
  };

  while (at < text.length) {
    const char = text[at] ?? '';
    let skipTo = -1;

    if (text.startsWith('--', at)) {
      flushPlain(at);

      if (lineStart && text.startsWith('-->', at)) endStatement();

      const newline = text.indexOf('\n', at);

      parts.push(' ');
      skipTo = newline === -1 ? text.length : newline;
    } else if (text.startsWith('/*', at)) {
      flushPlain(at);

      const end = blockCommentEnd(text, at);

      if (end === -1) return stop('a block comment');

      parts.push(' ');
      skipTo = end;
    } else if (char === "'") {
      flushPlain(at);

      const end = stringEnd(text, at);

      if (end === -1) return stop('a string');

      parts.push("''");
      skipTo = end;
    } else if (char === '"') {
      flushPlain(at);

      const quoted = quotedName(text, at);

      if (!quoted) return stop('a quoted name');

      parts.push(quoted.name);
      skipTo = quoted.end;
    } else if (char === '$') {
      const tag = dollarTag(text, at);

      if (tag) {
        flushPlain(at);

        const close = text.indexOf(tag, at + tag.length);

        if (close === -1) return stop('a dollar-quoted body');

        const body = text.slice(at + tag.length, close);

        if (depth >= MAX_DEPTH) return stop(null);

        const inner = readSql(body, depth + 1);

        bodyStatements.push(...inner.statements, ...inner.bodyStatements);

        if (inner.tooDeep) return stop(null);

        if (inner.unclosed) return stop(`${inner.unclosed} inside a dollar-quoted body`);

        parts.push(' $$ ');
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

  return { statements, bodyStatements };
}
