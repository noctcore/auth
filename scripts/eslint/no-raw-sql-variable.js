// The `no-restricted-syntax` selectors that keep the Drizzle adapter on
// Drizzle's parameter binding.
//
// `sql.raw(text)` splices `text` into the statement unescaped, and so does
// postgres.js's `sql.unsafe(text)`; `db.execute(text)` with a string turns it
// into `sql.raw` too. With anything but a string literal, a value can become
// SQL. Every value goes through the `sql` template (a bound parameter) or
// `sql.identifier` (an escaped name) instead.
//
// Refused, on any receiver, as a member `q.raw`, a computed member with a
// string or template key `sql['raw']`, or a destructured key
// `const { raw } = sql`:
// - a call of `raw` or `unsafe` whose first argument is not a plain string
//   literal (a variable, a template with or without expressions, a
//   concatenation, a call);
// - taking `raw` or `unsafe` without calling it on the spot (a destructured
//   or aliased `const splice = q.raw`), since it could be called later with
//   anything;
// - `execute` with a template literal, a concatenation, a variable or any
//   other expression that may be a string, rather than a `sql` template, a
//   `sql.*` call or a string literal;
// - `Reflect.get(x, 'raw')` and `Object.getOwnPropertyDescriptor(x, 'raw')`
//   (or `'unsafe'`, as a string or template key);
// - building a fragment by hand: `new SQL(...)` or `new StringChunk(...)`
//   (also through a namespace, `new orm.SQL(...)`), and importing
//   `StringChunk`, or `SQL` under another name, from drizzle-orm;
// - the driver client's `query` with anything but a string literal
//   (`db.$client.query(text)`).
// A name built at runtime (`x[name]`), or the client held in a variable, is
// not caught: the rule narrows the ways to slip, it does not prove there
// are none.

const MESSAGE =
  "Bind values with the sql template (or sql.identifier for a name); sql.raw, unsafe, execute and the client's query take only a sql template or a string literal, and a fragment is never built by hand.";

const NAMES = ['raw', 'unsafe'];

/**
 * The attribute tests of a member whose property is `name` (plain, computed
 * with a string, computed with a template), under the attribute path `at`.
 */
const member = (name, at = '') => [
  `[${at}computed=false][${at}property.name='${name}']`,
  `[${at}computed=true][${at}property.value='${name}']`,
  `[${at}computed=true][${at}property.quasis.0.value.cooked='${name}']`,
];

const NOT_LITERAL = ":not([arguments.0.type='Literal'])";

/** A value import from drizzle-orm (a type-only import builds nothing). */
const VALUE_IMPORT = "ImportDeclaration[source.value=/^drizzle-orm/]:not([importKind='type'])";
const NOT_TYPE = ":not([importKind='type'])";

/** Argument kinds that may be a string: anything but a `sql` template or a literal. */
const MAYBE_STRING =
  '[arguments.0.type=/^(TemplateLiteral|BinaryExpression|Identifier|MemberExpression|CallExpression|ConditionalExpression|LogicalExpression|AwaitExpression|SequenceExpression|TSAsExpression|TSNonNullExpression)$/]';

const SELECTORS = [
  ...NAMES.flatMap((name) => [
    // A call with anything but a literal.
    ...member(name, 'callee.').map((test) => `CallExpression${test}${NOT_LITERAL}`),
    // The member taken without being called on the spot.
    ...member(name).map(
      (test) => `MemberExpression${test}:not(CallExpression > MemberExpression.callee)`,
    ),
    // A destructured key.
    `ObjectPattern > Property[key.name='${name}']`,
    `ObjectPattern > Property[key.value='${name}']`,
    `ObjectPattern > Property[key.quasis.0.value.cooked='${name}']`,
  ]),
  ...member('execute', 'callee.').map(
    (test) => `CallExpression${test}${MAYBE_STRING}:not([arguments.0.callee.object.name='sql'])`,
  ),
  // Reflection with a raw or unsafe key, as a string or a template.
  ...['get', 'getOwnPropertyDescriptor'].flatMap((method) =>
    [
      `[arguments.1.value=/^(raw|unsafe)$/]`,
      `[arguments.1.quasis.0.value.cooked=/^(raw|unsafe)$/]`,
    ].map(
      (key) =>
        `CallExpression[callee.object.name=/^(Reflect|Object)$/][callee.property.name='${method}']${key}`,
    ),
  ),
  // A fragment built by hand, directly or through a namespace import.
  'NewExpression[callee.name=/^(SQL|StringChunk)$/]',
  'NewExpression[callee.property.name=/^(SQL|StringChunk)$/]',
  `${VALUE_IMPORT} > ImportSpecifier[imported.name='StringChunk']${NOT_TYPE}`,
  `${VALUE_IMPORT} > ImportSpecifier[imported.name='SQL'][local.name!='SQL']${NOT_TYPE}`,
  // The driver client's own query, with anything but a literal.
  ...member('query', 'callee.').flatMap((test) =>
    member('$client', 'callee.object.').map(
      (client) => `CallExpression${test}${client}${NOT_LITERAL}`,
    ),
  ),
];

/** The options for `no-restricted-syntax`, one entry per spelling. */
export const noRawSqlVariable = SELECTORS.map((selector) => ({ selector, message: MESSAGE }));
