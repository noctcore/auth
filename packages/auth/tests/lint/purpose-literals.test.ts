// Every purpose the core binds a secret to is declared once, in
// `crypto/purposes.ts`, so the purpose matrix in the attack suite (generated
// from that registry) sees every one of them.
//
// This parses every source file of the core and fails on:
// - a string or template literal that can reach the purpose argument of a
//   token or key helper (the first argument, the second for the key
//   derivations): `redeemLink`, `peekLink`, `issueLink`, `issueLinkToHash`,
//   `voidLinkByHash`, `issueCode`, `redeemCode`, `findLive`, `putKeyed`,
//   `findKeyed`, `extendLink`, `keyedHash`, `keyedHashes`, `deriveKey`,
//   `deriveKeys` (called by name, as a method, or by a string key), or the
//   list passed to `revokeAll`;
// - one given to a variable whose name ends in `purpose` or `purposes` in any
//   case (`const STATE_PURPOSE = 'oauth-state'`, `const purpose = 'x'`), to
//   a property or field named like a constant (`GRANT_PURPOSE`), as the
//   default of a parameter or of a destructured binding named like that
//   (`function f(purpose = 'x')`, `const { purpose = 'x' } = o`), or by a
//   later assignment (`purpose = 'x'`, `purpose ??= 'x'`,
//   `o.GRANT_PURPOSE = 'x'`);
// - one given as the `purpose` of an object passed to a call that seals or
//   opens a ciphertext (`seal`, `sealToken`, `encrypt`, `decrypt`), whether
//   the object is written in the call, spread into it, or built before it in
//   a variable of the same file (`const o = { purpose: 'x' }; seal(o)`, also
//   `o.purpose = 'x'`).
// "Can reach" walks both branches of a conditional, the operands of `??`,
// `||`, `&&` and `+`, parentheses and type assertions, the elements and
// values of array and object literals (a purpose list or map), the value a
// getter of such a map returns, and the string wrappers `String('x')`,
// `new String('x')`, ``String.raw`x` ``, `'x'.toString()` (also `trim`,
// `toLowerCase` and the like) and `['a', 'b'].join(':')`. A stored row's
// `purpose:` field elsewhere is data, not a declaration.
//
// The registry itself is the one file allowed all of these. It reads syntax,
// not types, and these stay out of reach on purpose:
// - a literal laundered through an unrelated variable
//   (`const LINK = 'x'; redeemLink(LINK, t)`), a copy of an options object
//   (`const b = o; seal(b)`), or an options object from another file or built
//   by `Object.assign`: there is no data flow, only names within one file;
// - a literal passed through any other function (`f('x')`, `Object.freeze`):
//   whether `f` returns its input is a question about types;
// - a method or arrow function in a purpose map (`{ get: () => 'x' }`): it is
//   not a purpose until it is called, and the call is the laundering above;
// - a lowercase `purpose` property assigned or declared outside a seal call
//   (`row.purpose = 'x'`, a class field `purpose`): that is a stored row's
//   data, which the guard has to keep allowing;
// - a computed key in a seal options object (`{ ['purpose']: 'x' }`).
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';

const SRC = join(import.meta.dirname, '..', '..', 'src');
const REGISTRY = 'crypto/purposes.ts';

/** The helpers that take a purpose, by the index of the purpose argument. */
const PURPOSE_ARGUMENT = new Map<string, number>(
  [
    'redeemLink',
    'peekLink',
    'issueLink',
    'issueLinkToHash',
    'voidLinkByHash',
    'issueCode',
    'redeemCode',
    'findLive',
    'putKeyed',
    'findKeyed',
    'extendLink',
    'keyedHash',
    'keyedHashes',
  ].map((name) => [name, 0] as const),
);

PURPOSE_ARGUMENT.set('deriveKey', 1).set('deriveKeys', 1);

/** The helper whose second argument is a list of purposes. */
const PURPOSE_LIST = 'revokeAll';

/** A variable named for a purpose, in any case; a property or field only as a constant. */
const NAMED_VARIABLE = /purposes?$/iu;
const NAMED_CONSTANT = /PURPOSES?$/u;

function sources(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);

    if (entry.isDirectory()) return sources(path);

    return entry.name.endsWith('.ts') ? [path] : [];
  });
}

const isLiteral = (node: ts.Node | undefined): boolean =>
  node !== undefined &&
  (ts.isStringLiteral(node) ||
    ts.isNoSubstitutionTemplateLiteral(node) ||
    ts.isTemplateExpression(node));

/** The operators whose result is one of their operands: a literal there can reach the call. */
const PASS_THROUGH = new Set([
  ts.SyntaxKind.QuestionQuestionToken,
  ts.SyntaxKind.BarBarToken,
  ts.SyntaxKind.AmpersandAmpersandToken,
  ts.SyntaxKind.PlusToken,
  ts.SyntaxKind.CommaToken,
]);

/**
 * The literals an expression can evaluate to or carry: the expression itself,
 * either branch of a conditional, the operands of `??`, `||`, `&&`, `+` and
 * `,`, through parentheses, `as`, `satisfies` and `!`, and the elements and
 * property values of array and object literals (a purpose list or map).
 */
function literalsIn(node: ts.Expression | undefined): ts.Expression[] {
  if (node === undefined) return [];
  if (isLiteral(node)) return [node];

  if (
    ts.isParenthesizedExpression(node) ||
    ts.isAsExpression(node) ||
    ts.isSatisfiesExpression(node) ||
    ts.isNonNullExpression(node) ||
    ts.isTypeAssertionExpression(node)
  )
    return literalsIn(node.expression);

  if (ts.isConditionalExpression(node))
    return [...literalsIn(node.whenTrue), ...literalsIn(node.whenFalse)];

  if (ts.isBinaryExpression(node) && PASS_THROUGH.has(node.operatorToken.kind))
    return [...literalsIn(node.left), ...literalsIn(node.right)];

  if (ts.isArrayLiteralExpression(node))
    return node.elements.flatMap((element) =>
      literalsIn(ts.isSpreadElement(element) ? element.expression : element),
    );

  if (ts.isObjectLiteralExpression(node))
    return node.properties.flatMap((property) => {
      if (ts.isPropertyAssignment(property)) return literalsIn(property.initializer);
      if (ts.isGetAccessor(property)) return returned(property.body).flatMap(literalsIn);

      return [];
    });

  return wrapped(node);
}

/** The string wrappers: calls whose result is the string they are given. */
const STRING_WRAPPERS = new Set(['String']);

/** String and array methods whose result is built from the literal they are called on. */
const STRING_METHODS = new Set([
  'toString',
  'valueOf',
  'trim',
  'trimStart',
  'trimEnd',
  'toLowerCase',
  'toUpperCase',
  'toLocaleLowerCase',
  'toLocaleUpperCase',
  'normalize',
  'concat',
  'slice',
  'substring',
  'padStart',
  'padEnd',
  'repeat',
  'replace',
  'replaceAll',
  'join',
]);

/** The expression without parentheses, assertions and `!`. */
function unwrap(node: ts.Expression): ts.Expression {
  return ts.isParenthesizedExpression(node) ||
    ts.isAsExpression(node) ||
    ts.isSatisfiesExpression(node) ||
    ts.isNonNullExpression(node) ||
    ts.isTypeAssertionExpression(node)
    ? unwrap(node.expression)
    : node;
}

/** The expressions a function body returns, not those of the functions nested in it. */
function returned(body: ts.Node | undefined): ts.Expression[] {
  if (body === undefined) return [];
  if (ts.isReturnStatement(body)) return body.expression === undefined ? [] : [body.expression];

  const found: ts.Expression[] = [];

  ts.forEachChild(body, (child) => {
    if (!ts.isFunctionLike(child)) found.push(...returned(child));
  });

  return found;
}

/** The literals a string wrapper carries: `String('x')`, `'x'.trim()`, ``String.raw`x` ``, `['a'].join(':')`. */
function wrapped(node: ts.Expression): ts.Expression[] {
  if (ts.isTaggedTemplateExpression(node)) {
    const { tag } = node;

    return ts.isPropertyAccessExpression(tag) &&
      ts.isIdentifier(tag.expression) &&
      tag.expression.text === 'String' &&
      tag.name.text === 'raw'
      ? [node.template]
      : [];
  }

  if (!ts.isCallExpression(node) && !ts.isNewExpression(node)) return [];

  const args = [...(node.arguments ?? [])];

  if (ts.isIdentifier(node.expression) && STRING_WRAPPERS.has(node.expression.text))
    return args.flatMap((argument) => literalsIn(argument));

  if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
    const { name, expression } = node.expression;

    if (!STRING_METHODS.has(name.text)) return [];

    return [
      ...literalsIn(expression),
      ...(name.text === 'concat' ? args.flatMap((argument) => literalsIn(argument)) : []),
    ];
  }

  return [];
}

/** The called name: `f(...)`, `a.b.f(...)`, `a?.f(...)`, `a['f'](...)`. */
function calleeName(callee: ts.Expression): string | null {
  if (ts.isIdentifier(callee)) return callee.text;
  if (ts.isPropertyAccessExpression(callee)) return callee.name.text;

  if (ts.isElementAccessExpression(callee) && isLiteral(callee.argumentExpression)) {
    const key = callee.argumentExpression;

    return ts.isStringLiteral(key) || ts.isNoSubstitutionTemplateLiteral(key) ? key.text : null;
  }

  return null;
}

/** The text of a property name, when it is one a reader can see. */
function propertyName(name: ts.PropertyName): string | null {
  return ts.isIdentifier(name) || ts.isStringLiteral(name) ? name.text : null;
}

/** The declared name of a binding, property or class field. */
function declaredName(node: ts.Node): string | null {
  if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name)) return node.name.text;
  if (ts.isPropertyAssignment(node) || ts.isPropertyDeclaration(node))
    return propertyName(node.name);

  return null;
}

/** A call that seals or opens a ciphertext: a `purpose` it is given names a sealed purpose. */
const SEALING = /seal|crypt/iu;

/** The assignment operators that give a name a new value. */
const ASSIGNMENT = new Set([
  ts.SyntaxKind.EqualsToken,
  ts.SyntaxKind.QuestionQuestionEqualsToken,
  ts.SyntaxKind.BarBarEqualsToken,
  ts.SyntaxKind.AmpersandAmpersandEqualsToken,
  ts.SyntaxKind.PlusEqualsToken,
]);

interface Target {
  readonly name: string;
  /** Whether it is a member (`a.x`, `a['x']`) and not a plain variable. */
  readonly member: boolean;
  /** The variable a member is read from, when it is a plain one. */
  readonly owner?: string | undefined;
}

/** The name an assignment target ends in: `x`, `a.x`, `a['x']`. */
function targetOf(target: ts.Expression): Target | null {
  const node = unwrap(target);

  if (ts.isIdentifier(node)) return { name: node.text, member: false };

  if (!ts.isPropertyAccessExpression(node) && !ts.isElementAccessExpression(node)) return null;

  const from = unwrap(node.expression);
  const owner = ts.isIdentifier(from) ? from.text : undefined;

  if (ts.isPropertyAccessExpression(node)) return { name: node.name.text, member: true, owner };

  const key = node.argumentExpression;

  return ts.isStringLiteral(key) || ts.isNoSubstitutionTemplateLiteral(key)
    ? { name: key.text, member: true, owner }
    : null;
}

/** Every purpose literal outside the registry in `code`, as `line: text`. */
export function purposeLiterals(code: string, file = 'file.ts'): string[] {
  const source = ts.createSourceFile(file, code, ts.ScriptTarget.Latest, true);
  const found = new Map<number, string>();

  // The options objects of this file by variable name: built by a declaration,
  // or given a `purpose` by a later assignment (`o.purpose = 'x'`).
  const objects = new Map<string, ts.ObjectLiteralExpression[]>();
  const assigned = new Map<string, ts.Expression[]>();

  const collect = (node: ts.Node): void => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      const value = unwrap(node.initializer);

      if (ts.isObjectLiteralExpression(value))
        objects.set(node.name.text, [...(objects.get(node.name.text) ?? []), value]);
    }

    if (ts.isBinaryExpression(node) && ASSIGNMENT.has(node.operatorToken.kind)) {
      const target = targetOf(node.left);

      if (target?.member && target.name === 'purpose' && target.owner !== undefined)
        assigned.set(target.owner, [...(assigned.get(target.owner) ?? []), node.right]);
    }

    ts.forEachChild(node, collect);
  };

  collect(source);

  /** The literals that can be the `purpose` of an options object given to a seal call. */
  const optionsPurposes = (argument: ts.Expression, seen = new Set<string>()): ts.Expression[] => {
    const node = unwrap(argument);

    if (ts.isObjectLiteralExpression(node))
      return node.properties.flatMap((property) => {
        if (ts.isPropertyAssignment(property) && propertyName(property.name) === 'purpose')
          return literalsIn(property.initializer);

        return ts.isSpreadAssignment(property) ? optionsPurposes(property.expression, seen) : [];
      });

    if (!ts.isIdentifier(node) || seen.has(node.text)) return [];

    seen.add(node.text);

    return [
      ...(objects.get(node.text) ?? []).flatMap((object) => optionsPurposes(object, seen)),
      ...(assigned.get(node.text) ?? []).flatMap((value) => literalsIn(value)),
    ];
  };

  const report = (nodes: readonly ts.Node[]) => {
    for (const node of nodes) {
      const start = node.getStart(source);
      const { line } = source.getLineAndCharacterOfPosition(start);

      found.set(start, `${line + 1}: ${node.getText(source)}`);
    }
  };

  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const name = calleeName(node.expression);
      const index = name === null ? undefined : PURPOSE_ARGUMENT.get(name);

      if (index !== undefined) report(literalsIn(node.arguments[index]));
      if (name === PURPOSE_LIST) report(literalsIn(node.arguments[1]));

      if (name !== null && SEALING.test(name)) {
        for (const argument of node.arguments) report(optionsPurposes(argument));
      }
    }

    const name = declaredName(node);
    const named = ts.isVariableDeclaration(node) ? NAMED_VARIABLE : NAMED_CONSTANT;

    if (name !== null && named.test(name))
      report(literalsIn((node as ts.VariableDeclaration | ts.PropertyAssignment).initializer));

    // A default of a parameter or of a destructured binding named like a purpose.
    if (ts.isParameter(node) || ts.isBindingElement(node)) {
      const names = [
        node.name,
        ...(ts.isBindingElement(node) && node.propertyName ? [node.propertyName] : []),
      ];

      if (
        names.some(
          (id) => (ts.isIdentifier(id) || ts.isStringLiteral(id)) && NAMED_VARIABLE.test(id.text),
        )
      )
        report(literalsIn(node.initializer));
    }

    // A destructuring assignment default: `({ purpose = 'x' } = o)`.
    if (ts.isShorthandPropertyAssignment(node) && NAMED_VARIABLE.test(node.name.text))
      report(literalsIn(node.objectAssignmentInitializer));

    // A later assignment: `purpose = 'x'`, `o.GRANT_PURPOSE = 'x'`.
    if (ts.isBinaryExpression(node) && ASSIGNMENT.has(node.operatorToken.kind)) {
      const target = targetOf(node.left);

      if (target !== null && (target.member ? NAMED_CONSTANT : NAMED_VARIABLE).test(target.name))
        report(literalsIn(node.right));
    }

    ts.forEachChild(node, visit);
  };

  visit(source);

  return [...found.entries()].sort(([a], [b]) => a - b).map(([, text]) => text);
}

describe('the purpose literal guard', () => {
  it('finds no purpose literal in the core outside the registry', () => {
    const offenders = sources(SRC)
      .map((path) => relative(SRC, path).split('\\').join('/'))
      .filter((path) => path !== REGISTRY)
      .flatMap((path) =>
        purposeLiterals(readFileSync(join(SRC, path), 'utf8'), path).map((hit) => `${path}:${hit}`),
      );

    expect(
      offenders,
      'Declare the purpose in src/crypto/purposes.ts and pass the registry entry instead',
    ).toEqual([]);
  });

  it.each([
    ['a registry entry', 'await core.tokens.redeemLink(TOKEN_PURPOSE.oauthState, token);'],
    ['a constant from the registry', 'const STATE_PURPOSE = TOKEN_PURPOSE.oauthState;'],
    ['a helper result', 'await tokens.redeemLink(apiKeyGrantPurpose(id), token);'],
    ['a key derivation from the registry', 'deriveKeys(secrets, ROOT_KEY_PURPOSE.codes);'],
    ['a parameter', 'function f(purpose: string) { return tokens.peekLink(purpose, t); }'],
    ['a message literal in second place', "core.keyedHash(KEYED_HASH_PURPOSE.x, 'message');"],
    ['a list of registry entries', 'await tokens.revokeAll(id, [PURPOSE.emailChange]);'],
    ['another call with a literal', "store.find('device-code', hash);"],
    ["a stored row's purpose field", "store.put({ purpose: 'conformance', userId });"],
    ['an unrelated name', "const DOOR = 'account';"],
    ['a comparison in a condition', "tokens.peekLink(kind === 'code' ? PURPOSE.a : PURPOSE.b, t);"],
    ['an unrelated object', "const LIMITS = { reset: 'password-reset' };"],
    ['a seal with a registry purpose', 'seal({ purpose: SEALED_PURPOSE.oauthToken, token });'],
    [
      'the laundered variable this guard does not see',
      "const LINK = 'x'; tokens.redeemLink(LINK, t);",
    ],
    ['a default from the registry', 'function f(purpose = TOKEN_PURPOSE.oauthState) {}'],
    [
      'a destructuring default from the registry',
      'const { purpose = SEALED_PURPOSE.x } = options;',
    ],
    ['a default of an unrelated name', "function f(label = 'x', { mode = 'strict' } = {}) {}"],
    ['a later assignment from the registry', 'purpose = TOKEN_PURPOSE.oauthState;'],
    ['a later assignment to an unrelated name', "let label; label = 'x'; mode ??= 'y';"],
    ['a row field assigned later', "row.purpose = 'conformance'; row['purpose'] = 'x';"],
    [
      'an options object with a registry purpose',
      'const o = { purpose: SEALED_PURPOSE.x }; seal(o);',
    ],
    [
      'a purpose assigned from the registry',
      'const o = {}; o.purpose = SEALED_PURPOSE.x; seal(o);',
    ],
    [
      'an options object that is never sealed',
      "const o = { purpose: 'conformance' }; store.put(o);",
    ],
    ['an options object passed to an unrelated call', "const o = { purpose: 'x' }; log(o);"],
    ['an options object of another name', "const o = { purpose: 'x' }; seal(p);"],
    [
      'a copied options object (a documented limit)',
      "const o = { purpose: 'x' }; const b = o; seal(b);",
    ],
    [
      'a function that returns its input (a documented limit)',
      "tokens.redeemLink(identity('x'), t);",
    ],
    ['a frozen literal (a documented limit)', "tokens.redeemLink(Object.freeze('x'), t);"],
    ['an arrow in a purpose map (a documented limit)', "const PURPOSE = { reset: () => 'x' };"],
    [
      'a method in a purpose map (a documented limit)',
      "const PURPOSE = { reset() { return 'x'; } };",
    ],
    ['a computed purpose key (a documented limit)', "seal({ ['purpose']: 'x' });"],
    ['a wrapper of something else', 'tokens.redeemLink(String(PURPOSE.a), t);'],
    ['a method on something else', 'tokens.redeemLink(PURPOSE.a.toString(), t);'],
    [
      'a getter that returns the registry',
      'const PURPOSE = { get reset() { return TOKEN_PURPOSE.a; } };',
    ],
    [
      'a getter whose nested function returns a literal',
      "const PURPOSE = { get reset() { return () => 'x'; } };",
    ],
  ])('allows %s', (_, code) => {
    expect(purposeLiterals(code)).toEqual([]);
  });

  it.each([
    ['a method call', "await core.tokens.redeemLink('oauth-state', token);"],
    ['an optional call', "await core?.tokens?.peekLink('email-change', token);"],
    ['a call by a string key', "await tokens['issueLink']('x', id, ttl);"],
    ['a plain call', "deriveKey(secret, 'codes');"],
    ['a template literal', 'tokens.redeemLink(`api-key-grant:${id}`, token);'],
    ['a template literal with no literal head', 'tokens.redeemLink(`${GRANT}:${id}`, token);'],
    ['a template with no substitution', 'core.keyedHashes(`oauth-account`, subject);'],
    ['a code redemption', "tokens.redeemCode('password-reset', id, code, 5);"],
    ['a keyed marker', "tokens.putKeyed('email-reserved', id, key, ttl);"],
    ['a literal in a revoke list', "tokens.revokeAll(id, [PURPOSE.a, 'email-change']);"],
    ['a purpose constant', "const STATE_PURPOSE = 'oauth-state';"],
    ['an exported purpose constant', "export const DEVICE_PURPOSE = 'device-code';"],
    ['a purpose constant behind as const', "const X_PURPOSE = 'x' as const;"],
    ['a purpose property', "const PURPOSE = { DEVICE_PURPOSE: 'device-code' };"],
    ['a local purpose', 'const purpose = `api-key-grant:${id}`;'],
    ['a class field', "class A { static readonly GRANT_PURPOSE = 'api-key-grant'; }"],
    ['a conditional at the call', "tokens.redeemLink(flag ? 'magic-link' : PURPOSE.x, t);"],
    ['a fallback at the call', "core.keyedHash(given ?? 'oauth-account', subject);"],
    ['a parenthesized literal', "deriveKeys(secrets, ('codes' as string));"],
    ['a conditional purpose constant', "const STATE_PURPOSE = flag ? X : 'oauth-state';"],
    ['a revoke list behind a conditional', "tokens.revokeAll(id, flag ? ['email-change'] : []);"],
    ['a seal call', "seal({ purpose: 'new-sealed', token });"],
    ['an encrypt context', "cipher.encrypt(bytes, { ...binding, purpose: 'oauth-token' });"],
    ['a default parameter', "function f(purpose = 'x') { return g(purpose); }"],
    [
      'a default parameter in any case',
      "const f = (STATE_PURPOSE = 'oauth-state') => STATE_PURPOSE;",
    ],
    ['a default of a template', 'function f(purpose = `grant:${id}`) {}'],
    ['a default behind a fallback', "function f(purpose = given ?? 'x') {}"],
    ['a constructor parameter default', "class A { constructor(private purpose = 'x') {} }"],
    ['a destructuring default', "const { purpose = 'x' } = options;"],
    ['a destructuring default with a rename', "const { purpose: kind = 'x' } = options;"],
    ['a destructuring default behind a rename', "const { kind: purpose = 'x' } = options;"],
    ['a destructuring default in a parameter', "function f({ purpose = 'x' }: Options) {}"],
    ['a nested destructuring default', "const { binding: { purpose = 'x' } } = options;"],
    ['an array destructuring default', "const [purpose = 'x'] = list;"],
    ['a destructuring assignment default', "({ purpose = 'x' } = options);"],
    ['a later assignment', "let purpose; purpose = 'x';"],
    ['a later assignment in any case', "STATE_PURPOSE = 'oauth-state';"],
    ['a fallback assignment', "purpose ??= 'x';"],
    ['an or assignment', "purpose ||= 'x';"],
    ['an appending assignment', "purpose += 'x';"],
    ['a later assignment behind a conditional', "purpose = flag ? 'a' : OTHER;"],
    ['a property assignment of a constant name', "registry.GRANT_PURPOSE = 'api-key-grant';"],
    ['a bracket assignment of a constant name', "registry['GRANT_PURPOSE'] = 'api-key-grant';"],
    ['an options object built before a seal call', "const o = { purpose: 'x', token }; seal(o);"],
    [
      'an options object built before an encrypt call',
      "const o = { purpose: 'x' }; cipher.encrypt(b, o);",
    ],
    ['an options object behind as const', "const o = { purpose: 'x' } as const; seal(o);"],
    ['an options object of a method call', "const o = { purpose: 'x' }; vault.sealToken(o);"],
    [
      'an options object spread into a seal call',
      "const o = { purpose: 'x' }; seal({ ...o, token });",
    ],
    ['an options object spread twice', "const a = { purpose: 'x' }; const b = { ...a }; seal(b);"],
    [
      'an options object built after the call in source order',
      "function f() { seal(o); } const o = { purpose: 'x' };",
    ],
    ['a purpose assigned to an options object', "const o = {}; o.purpose = 'x'; seal(o);"],
    [
      'a bracket purpose assigned to an options object',
      "const o = {}; o['purpose'] = 'x'; decrypt(o);",
    ],
    ['a wrapper call', "tokens.redeemLink(String('x'), t);"],
    ['a wrapper call with a template', 'tokens.redeemLink(String(`grant:${id}`), t);'],
    ['a constructed wrapper', "tokens.redeemLink(new String('x'), t);"],
    ['a raw template', 'tokens.redeemLink(String.raw`x`, t);'],
    ['a method on a literal', "tokens.redeemLink('x'.toString(), t);"],
    ['a trimmed literal', "core.keyedHash('x'.trim().toLowerCase(), subject);"],
    ['a concatenation call on a literal', "tokens.redeemLink('grant:'.concat(id), t);"],
    ['a concatenation call with a literal argument', "tokens.redeemLink(prefix.concat('x'), t);"],
    ['a joined literal list', "tokens.redeemLink(['a', id].join(':'), t);"],
    ['a wrapper in a purpose constant', "const STATE_PURPOSE = String('oauth-state');"],
    ['a wrapper in an assignment', "purpose = String('x');"],
    ['a wrapper in a default', "function f(purpose = String('x')) {}"],
    ['a wrapper in a seal options object', "seal({ purpose: String('x') });"],
    ['a wrapper in a revoke list', "tokens.revokeAll(id, [String('email-change')]);"],
    ['a conditional inside a wrapper', "tokens.redeemLink(String(flag ? 'a' : B), t);"],
  ])('refuses %s', (_, code) => {
    expect(purposeLiterals(code)).toHaveLength(1);
  });

  it.each([
    [
      'an object purpose map',
      "export const PURPOSE = { magicLink: 'magic-link', other: 'o' } as const;",
      2,
    ],
    ['a purpose list', "const RESET_PURPOSES = ['password-reset', PURPOSE.x, 'ticket'];", 2],
    ['a spread in a purpose list', "const PURPOSES = [...OTHER, 'extra'];", 1],
    ['a nested purpose map', "const PURPOSE = { links: { reset: 'password-reset' } };", 1],
    [
      'a getter in a purpose map',
      "const PURPOSE = { get reset() { return 'password-reset'; } };",
      1,
    ],
    [
      'a getter with branches',
      "const PURPOSE = { get reset() { if (flag) return 'a'; return 'b'; } };",
      2,
    ],
    ['a getter behind a wrapper', "const PURPOSE = { get reset() { return String('a'); } };", 1],
    ['a getter next to a plain entry', "const PURPOSE = { x: 'x', get y() { return 'y'; } };", 2],
    ['a getter in a nested purpose map', "const PURPOSE = { a: { get b() { return 'b'; } } };", 1],
    ['a getter in a seal options object', "seal({ purpose: { get p() { return 'x'; } } });", 1],
    ['a getter in a default', "function f(purpose = { get p() { return 'x'; } }) {}", 1],
    ['a getter in an assignment', "purpose = { get p() { return 'x'; } };", 1],
  ])('refuses every literal in %s', (_, code, count) => {
    expect(purposeLiterals(code)).toHaveLength(count);
  });
});
