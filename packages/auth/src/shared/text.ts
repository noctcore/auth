/**
 * Checks for text that is about to be stored or shown. A JavaScript string
 * can hold a lone UTF-16 surrogate, which is not text: UTF-8 turns it into
 * U+FFFD (so two different strings store as one), and PostgreSQL refuses it
 * inside JSON (`jsonb`), so a value that reaches a row's JSON data makes the
 * write throw. PostgreSQL also refuses a NUL in any text, in a column or in JSON.
 */

/** A lone surrogate: a high surrogate without its low half, or a low one without its high half. */
export const LONE_SURROGATE = /\p{Cs}/u;

// eslint-disable-next-line no-control-regex -- a NUL is what the pattern finds
const UNSTORABLE = /[\p{Cs}\u0000]/gu;
// eslint-disable-next-line no-control-regex -- a NUL is what the pattern finds
const UNSTORABLE_CHAR = /[\p{Cs}\u0000]/u;

/**
 * Whether `value` is a string a database can hold as it was sent: no NUL and
 * no lone surrogate. For an id or a name that is looked up or written as is.
 */
export function isStorableText(value: unknown): value is string {
  return typeof value === 'string' && !UNSTORABLE_CHAR.test(value);
}

/**
 * `text` with each lone surrogate and NUL replaced by U+FFFD, for a value
 * kept as it was sent (a user agent): the write then cannot throw, and what
 * is shown later is what a UTF-8 round trip would have made of it anyway.
 */
export function storableText(text: string): string {
  return text.replace(UNSTORABLE, '\uFFFD');
}

/** A lone high surrogate at the end of a string, left there by a cut through a pair. */
const TRAILING_HIGH = /[\uD800-\uDBFF]$/u;

/**
 * `text` cut to at most `max` UTF-16 code units, without splitting a
 * surrogate pair: a pair the cut would split is dropped whole, so a
 * well-formed string stays well-formed.
 */
export function truncateText(text: string, max: number): string {
  if (text.length <= max) return text;

  const cut = text.slice(0, max);

  return TRAILING_HIGH.test(cut) ? cut.slice(0, -1) : cut;
}
