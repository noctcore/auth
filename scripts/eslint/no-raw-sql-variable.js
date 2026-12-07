// The `no-restricted-syntax` selectors that keep the Drizzle adapter on
// Drizzle's parameter binding.
//
// `sql.raw(text)` splices `text` into the statement unescaped, and so does
// postgres.js's `sql.unsafe(text)`: with anything but a string literal, a
// value can become SQL. Every value goes through the `sql` template (a bound
// parameter) or `sql.identifier` (an escaped name) instead. Refused: a call
// whose first argument is not a plain string literal (a variable, a template
// with or without expressions, a concatenation), and taking `sql.raw` without
// calling it, which would let it be called later with anything. A literal
// still passes, because a fixed fragment cannot carry a value.

const MESSAGE =
  'Bind values with the sql template (or sql.identifier for a name); sql.raw and unsafe take only a string literal.';

const SELECTORS = [
  "CallExpression[callee.property.name='raw']:not([arguments.0.type='Literal'])",
  "MemberExpression[property.name='raw'][object.name='sql']:not(CallExpression > MemberExpression.callee)",
  "CallExpression[callee.property.name='unsafe']:not([arguments.0.type='Literal'])",
];

/** The options for `no-restricted-syntax`, one entry per spelling. */
export const noRawSqlVariable = SELECTORS.map((selector) => ({ selector, message: MESSAGE }));
