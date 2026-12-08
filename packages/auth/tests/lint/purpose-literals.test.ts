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
//   case (`const STATE_PURPOSE = 'oauth-state'`, `const purpose = 'x'`), or to
//   a property or field named like a constant (`GRANT_PURPOSE`);
// - one given as the `purpose` of an object passed to a call that seals or
//   opens a ciphertext (`seal`, `sealToken`, `encrypt`, `decrypt`).
// "Can reach" walks both branches of a conditional, the operands of `??`,
// `||`, `&&` and `+`, parentheses and type assertions, and the elements and
// values of array and object literals (a purpose list or map). A stored row's
// `purpose:` field elsewhere is data, not a declaration.
//
// The registry itself is the one file allowed all of these. It reads syntax,
// not types: a literal laundered through an unrelated variable
// (`const LINK = 'x'; redeemLink(LINK, t)`) is not seen.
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
    return node.properties.flatMap((property) =>
      ts.isPropertyAssignment(property) ? literalsIn(property.initializer) : [],
    );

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

/** Every purpose literal outside the registry in `code`, as `line: text`. */
function purposeLiterals(code: string, file = 'file.ts'): string[] {
  const source = ts.createSourceFile(file, code, ts.ScriptTarget.Latest, true);
  const found = new Map<number, string>();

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
        for (const argument of node.arguments) {
          if (!ts.isObjectLiteralExpression(argument)) continue;

          for (const property of argument.properties) {
            if (ts.isPropertyAssignment(property) && propertyName(property.name) === 'purpose')
              report(literalsIn(property.initializer));
          }
        }
      }
    }

    const name = declaredName(node);
    const named = ts.isVariableDeclaration(node) ? NAMED_VARIABLE : NAMED_CONSTANT;

    if (name !== null && named.test(name))
      report(literalsIn((node as ts.VariableDeclaration | ts.PropertyAssignment).initializer));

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
  ])('refuses every literal in %s', (_, code, count) => {
    expect(purposeLiterals(code)).toHaveLength(count);
  });
});
