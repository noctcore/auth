// Every purpose the core binds a secret to is declared once, in
// `crypto/purposes.ts`, so the purpose matrix in the attack suite (generated
// from that registry) sees every one of them.
//
// This parses every source file of the core and fails on:
// - a string or template literal passed as the purpose to a token or key
//   helper (the first argument, the second for the key derivations): `redeemLink`, `peekLink`, `issueLink`,
//   `issueLinkToHash`, `voidLinkByHash`, `issueCode`, `redeemCode`,
//   `findLive`, `putKeyed`, `findKeyed`, `extendLink`, `keyedHash`,
//   `keyedHashes`, `deriveKey`, `deriveKeys` (called by name, as a method,
//   or by a string key), and a list literal of strings passed to `revokeAll`;
// - a string or template literal given to a variable whose name ends in
//   `purpose` or `purposes` in any case (`const STATE_PURPOSE = 'oauth-state'`,
//   `const purpose = 'x'`), or to a property or field named like a constant
//   (`GRANT_PURPOSE`; a stored row's `purpose:` field is data, not a declaration).
//
// The registry itself is the one file allowed both. It reads syntax, not
// types: a literal laundered through an unrelated variable is not seen.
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

/** The declared name of a binding, property or assignment target. */
function declaredName(node: ts.Node): string | null {
  if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name)) return node.name.text;

  if (ts.isPropertyAssignment(node) || ts.isPropertyDeclaration(node)) {
    const name = node.name;

    return ts.isIdentifier(name) || ts.isStringLiteral(name) ? name.text : null;
  }

  return null;
}

/** Every purpose literal outside the registry in `code`, as `line: text`. */
function purposeLiterals(code: string, file = 'file.ts'): string[] {
  const source = ts.createSourceFile(file, code, ts.ScriptTarget.Latest, true);
  const found: string[] = [];

  const report = (node: ts.Node) => {
    const { line } = source.getLineAndCharacterOfPosition(node.getStart(source));

    found.push(`${line + 1}: ${node.getText(source)}`);
  };

  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const name = calleeName(node.expression);
      const index = name === null ? undefined : PURPOSE_ARGUMENT.get(name);
      const second = node.arguments[1];

      if (index !== undefined && isLiteral(node.arguments[index])) report(node);

      if (
        name === PURPOSE_LIST &&
        second !== undefined &&
        ts.isArrayLiteralExpression(second) &&
        second.elements.some((element) => isLiteral(element))
      )
        report(node);
    }

    const name = declaredName(node);

    const named = ts.isVariableDeclaration(node) ? NAMED_VARIABLE : NAMED_CONSTANT;

    if (name !== null && named.test(name)) {
      const value = (node as ts.VariableDeclaration | ts.PropertyAssignment).initializer;

      const unwrapped =
        value && (ts.isAsExpression(value) || ts.isSatisfiesExpression(value))
          ? value.expression
          : value;

      if (isLiteral(unwrapped)) report(node);
    }

    ts.forEachChild(node, visit);
  };

  visit(source);

  return found;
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
  ])('refuses %s', (_, code) => {
    expect(purposeLiterals(code)).toHaveLength(1);
  });
});
