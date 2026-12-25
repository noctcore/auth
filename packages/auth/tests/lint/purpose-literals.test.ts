// Every purpose the core binds a secret to is declared once, in
// `crypto/purposes.ts`, so the purpose matrix in the attack suite (generated
// from that registry) sees every one of them.
//
// This parses every source file of the core and fails on:
// - a string or template literal that can reach the purpose argument of a
//   token or key helper (the first argument, the second for the key
//   derivations): `redeemLink`, `peekLink`, `issueLink`, `issueLinkToHash`,
//   `voidLinkByHash`, `issueCode`, `issueCodeAndLink`, `redeemCode`, `findLive`, `putKeyed`,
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
//   a variable (`const o = { purpose: 'x' }; seal(o)`, also `let o; o = {
//   purpose: 'x' }`, an object picked by a conditional, `??`, `||` or `&&`
//   (in the call, in a spread or in a variable), a `purpose` getter, an
//   inline assignment (`seal({ purpose: kind = 'x' })`, `seal(o = { purpose:
//   'x' })`), or `o.purpose = 'x'`). Variables are matched by name within the
//   function that declares or assigns them and the functions inside it, so
//   an `o` of another function is not read, while a same-named `o` in an
//   enclosing scope is (shadowing is not modelled);
// - the same through a callee bound to another name in the same file: a plain
//   alias (`const s = seal`, `let s = vault.seal`, `s = seal`, a chain of
//   them, a cycle among them that reaches `seal`, `seal.bind(null)`,
//   `(0, seal)`, `other ?? seal`, `flag && seal`, `s ||= seal`, a parameter
//   default `function f(s = seal)`, a destructuring default
//   `const { s = seal } = o`), a destructured one (`const { seal: s } = vault`,
//   `({ seal: s } = vault)`), or an import rename (`import { seal as s }`), a
//   `new` expression (`new Seal({ purpose: 'x' })`) and a tagged template whose
//   tag is one of these, with the options object in a substitution
//   (``seal`${{ purpose: 'x' }}` ``); an alias is matched by name anywhere in
//   the file, so shadowing is not modelled, and a name stays an alias after a
//   later reassignment (it catches more, not less);
// - one given as a renamed destructuring assignment default in a
//   destructuring target (`({ purpose: kind = 'x' } = o)`, nested in an
//   object or array target, or in `for...of` / `for...in`), or anywhere inside
//   a sealing call's arguments (`seal(f({ purpose: k = 'x' }))`).
// "Can reach" walks both branches of a conditional, the operands of `??`,
// `||`, `&&`, `+` and `,`, the right side of an assignment (`a = 'x'`,
// `a ??= 'x'`), parentheses and type assertions, the elements and
// values of array and object literals (a purpose list or map), the value a
// getter of such a map returns, and the string wrappers `String('x')`,
// `new String('x')`, ``String.raw`x` ``, a call of `toString`, `valueOf`,
// `trim`, `trimStart`, `trimEnd`, `toLowerCase`, `toUpperCase`,
// `toLocaleLowerCase`, `toLocaleUpperCase`, `normalize`, `concat`, `slice`,
// `substring`, `padStart`, `padEnd`, `repeat`, `replace`, `replaceAll` or
// `join` on a literal (`'x'.trim()`, `['a', 'b'].join(':')`); for `concat` the
// arguments count too (`prefix.concat('x')`). A stored row's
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
// - a computed key in a seal options object (`{ ['purpose']: 'x' }`);
// - any other string method or call shape: `'x'.at(0)`, a chain through
//   `split`, `'x'['trim']()`, `globalThis.String('x')`,
//   `String.raw({ raw: ['x'] })`;
// - an alias bound in another file (`import { s } from './alias'; s({ purpose:
//   'x' })`), through a conditional (`const s = flag ? seal : other`), an index
//   or a member of an object (`[seal][0]`, `const [s] = [seal]`,
//   `o.s = seal; o.s(...)`), an `import s = vault.seal` alias, or called
//   through `Reflect.apply(seal, ...)`, `seal.call(...)`, `seal.apply(...)` or
//   `s.call(...)` on an alias;
// - `this` as the options object (`this.purpose = 'x'; seal(this)`);
// - an options object assigned inside a nested function and sealed outside it.
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';
import { PACKAGE_DIR } from '../attacks/package-dir';

const SRC = join(PACKAGE_DIR, 'src');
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
    'issueCodeAndLink',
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

/** The operators that pick one of their operands as an options object. */
const PICKS = new Set([
  ts.SyntaxKind.QuestionQuestionToken,
  ts.SyntaxKind.BarBarToken,
  ts.SyntaxKind.AmpersandAmpersandToken,
]);

/**
 * The literals an expression can evaluate to or carry: the expression itself,
 * either branch of a conditional, the operands of `??`, `||`, `&&`, `+` and
 * `,`, the right side of an assignment (`kind = 'x'`, `kind ??= 'x'`),
 * through parentheses, `as`, `satisfies` and `!`, and the elements and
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

  if (ts.isBinaryExpression(node) && ASSIGNMENT.has(node.operatorToken.kind))
    return literalsIn(node.right);

  if (ts.isArrayLiteralExpression(node))
    return node.elements.flatMap((element) =>
      literalsIn(ts.isSpreadElement(element) ? element.expression : element),
    );

  if (ts.isObjectLiteralExpression(node))
    return node.properties.flatMap((property) => {
      if (ts.isPropertyAssignment(property)) return literalsIn(property.initializer);
      if (ts.isGetAccessor(property)) return returned(property.body).flatMap(literalsIn);
      if (ts.isSpreadAssignment(property)) return literalsIn(property.expression);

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

/** Whether `node` sits in the target of a destructuring assignment or a `for...of`/`for...in` loop. */
function isDestructuringTarget(node: ts.Node): boolean {
  for (let current = node; current.parent !== undefined; current = current.parent) {
    const { parent } = current;

    if (
      ts.isBinaryExpression(parent) &&
      parent.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      parent.left === current
    )
      return true;

    if (
      (ts.isForOfStatement(parent) || ts.isForInStatement(parent)) &&
      parent.initializer === current
    )
      return true;

    // A nested pattern inside an enclosing object or array destructuring target.
    if (ts.isPropertyAssignment(parent) && parent.initializer === current) continue;
    if (ts.isObjectLiteralExpression(parent) || ts.isArrayLiteralExpression(parent)) continue;
    if (ts.isSpreadElement(parent) && parent.expression === current) continue;

    if (
      ts.isParenthesizedExpression(parent) ||
      ts.isAsExpression(parent) ||
      ts.isSatisfiesExpression(parent) ||
      ts.isNonNullExpression(parent) ||
      ts.isTypeAssertionExpression(parent)
    )
      continue;

    return false;
  }

  return false;
}

/**
 * Whether `node` sits anywhere inside an argument of a sealing call: a call or
 * `new` expression of a sealing callee, or a tagged template whose tag is one.
 */
function isInsideSealingCallArgument(
  node: ts.Node,
  isSealingCallee: (callee: ts.Expression) => boolean,
): boolean {
  for (let current = node; current.parent !== undefined; current = current.parent) {
    const { parent } = current;

    if (
      (ts.isCallExpression(parent) || ts.isNewExpression(parent)) &&
      (parent.arguments ?? []).some((argument) => argument === current) &&
      isSealingCallee(parent.expression)
    )
      return true;

    if (
      ts.isTaggedTemplateExpression(parent) &&
      parent.template === current &&
      isSealingCallee(parent.tag)
    )
      return true;
  }

  return false;
}

/** Every purpose literal outside the registry in `code`, as `line: text`. */
function purposeLiterals(code: string, file = 'file.ts'): string[] {
  const source = ts.createSourceFile(file, code, ts.ScriptTarget.Latest, true);
  const found = new Map<number, string>();

  // The options objects of this file by variable name: built by a declaration
  // or an assignment (`o = { purpose: 'x' }`, through a conditional or `??`), or
  // given a `purpose` by a later assignment (`o.purpose = 'x'`). Each is kept
  // with the function it sits in, and a seal call sees only those of the
  // functions around it (and the file's top level).
  interface Held<T> {
    readonly scope: ts.Node;
    readonly value: T;
  }

  const objects = new Map<string, Held<ts.ObjectLiteralExpression>[]>();
  const assigned = new Map<string, Held<ts.Expression>[]>();

  const scopeOf = (node: ts.Node): ts.Node => {
    let at = node.parent;

    while (!ts.isFunctionLike(at) && !ts.isSourceFile(at)) at = at.parent;

    return at;
  };

  const visible = (held: Held<unknown>, call: ts.Node): boolean => {
    for (let at: ts.Node | undefined = call; at; at = at.parent) if (at === held.scope) return true;

    return false;
  };

  const keep = <T>(map: Map<string, Held<T>[]>, name: string, at: ts.Node, value: T): void => {
    map.set(name, [...(map.get(name) ?? []), { scope: scopeOf(at), value }]);
  };

  /** The object literals an expression can be: through a conditional, `??`, `||`, `&&` and assignments. */
  const objectsIn = (expression: ts.Expression): ts.ObjectLiteralExpression[] => {
    const node = unwrap(expression);

    if (ts.isObjectLiteralExpression(node)) return [node];
    if (ts.isConditionalExpression(node))
      return [...objectsIn(node.whenTrue), ...objectsIn(node.whenFalse)];

    if (ts.isBinaryExpression(node) && PICKS.has(node.operatorToken.kind))
      return [...objectsIn(node.left), ...objectsIn(node.right)];

    if (ts.isBinaryExpression(node) && ASSIGNMENT.has(node.operatorToken.kind))
      return objectsIn(node.right);

    return [];
  };

  const collect = (node: ts.Node): void => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      for (const object of objectsIn(node.initializer)) keep(objects, node.name.text, node, object);
    }

    if (ts.isBinaryExpression(node) && ASSIGNMENT.has(node.operatorToken.kind)) {
      const target = targetOf(node.left);

      if (
        target !== null &&
        !target.member &&
        node.operatorToken.kind === ts.SyntaxKind.EqualsToken
      ) {
        for (const object of objectsIn(node.right)) keep(objects, target.name, node, object);
      }

      if (target?.member && target.name === 'purpose' && target.owner !== undefined)
        keep(assigned, target.owner, node, node.right);
    }

    ts.forEachChild(node, collect);
  };

  collect(source);

  // The names bound to a sealing callee: `const s = seal`, `let s = vault.seal`,
  // `s = seal`, `const s = seal.bind(null)`, `const { seal: s } = vault`,
  // `({ seal: s } = vault)`, and chains of them. Matched by name anywhere in
  // the file (shadowing and scope are not modelled, so a reassignment later
  // does not remove one).
  const aliases = new Set<string>();

  const isSealingCallee = (callee: ts.Expression): boolean => {
    const node = unwrap(callee);
    const name = calleeName(node);

    if (name !== null && SEALING.test(name)) return true;

    return ts.isIdentifier(node) && aliases.has(node.text);
  };

  /**
   * The callees an expression can evaluate to: through `.bind(...)`, a comma
   * (`(0, seal)`) and the operands of `||`, `??` and `&&` (its right side).
   */
  const calleesOf = (expression: ts.Expression): ts.Expression[] => {
    const node = unwrap(expression);

    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.name.text === 'bind'
    )
      return calleesOf(node.expression.expression);

    if (ts.isBinaryExpression(node)) {
      const { kind } = node.operatorToken;

      if (kind === ts.SyntaxKind.CommaToken || kind === ts.SyntaxKind.AmpersandAmpersandToken)
        return calleesOf(node.right);

      if (kind === ts.SyntaxKind.BarBarToken || kind === ts.SyntaxKind.QuestionQuestionToken)
        return [...calleesOf(node.left), ...calleesOf(node.right)];
    }

    return [node];
  };

  const aliasesIn = (node: ts.Node): [string, ts.Expression][] => {
    const found: [string, ts.Expression][] = [];

    const walk = (current: ts.Node): void => {
      // `const s = seal`, a parameter default (`function f(s = seal)`).
      if (
        (ts.isVariableDeclaration(current) || ts.isParameter(current)) &&
        ts.isIdentifier(current.name) &&
        current.initializer
      )
        found.push([current.name.text, current.initializer]);

      // A destructuring default: `const { s = seal } = o`, `const { x: s = seal } = o`.
      if (ts.isBindingElement(current) && ts.isIdentifier(current.name) && current.initializer)
        found.push([current.name.text, current.initializer]);

      if (
        ts.isBinaryExpression(current) &&
        ASSIGNMENT.has(current.operatorToken.kind) &&
        current.operatorToken.kind !== ts.SyntaxKind.PlusEqualsToken
      ) {
        const target = unwrap(current.left);

        if (ts.isIdentifier(target)) found.push([target.text, current.right]);
      }

      // `const { seal: s } = vault`: the property name is the callee.
      if (
        ts.isBindingElement(current) &&
        ts.isIdentifier(current.name) &&
        current.propertyName !== undefined &&
        (ts.isIdentifier(current.propertyName) || ts.isStringLiteral(current.propertyName))
      )
        found.push([current.name.text, ts.factory.createIdentifier(current.propertyName.text)]);

      // `import { seal as s } from './x'`.
      if (ts.isImportSpecifier(current) && current.propertyName !== undefined)
        found.push([current.name.text, ts.factory.createIdentifier(current.propertyName.text)]);

      // `({ seal: s } = vault)`, also with a default (`{ seal: s = f }`).
      if (ts.isPropertyAssignment(current) && isDestructuringTarget(current.parent)) {
        const key = propertyName(current.name);
        const value = unwrap(current.initializer);

        const target =
          ts.isBinaryExpression(value) && value.operatorToken.kind === ts.SyntaxKind.EqualsToken
            ? unwrap(value.left)
            : value;

        if (key !== null && ts.isIdentifier(target))
          found.push([target.text, ts.factory.createIdentifier(key)]);
      }

      ts.forEachChild(current, walk);
    };

    walk(node);

    return found;
  };

  // A work list, so a long chain resolves in one pass whatever its order: a
  // value that names a sealing callee seeds an alias, one that names another
  // name waits on it.
  const waiting = new Map<string, string[]>();
  const queue: string[] = [];

  for (const [alias, value] of aliasesIn(source)) {
    const callees = calleesOf(value);

    if (callees.some(isSealingCallee)) queue.push(alias);
    else {
      for (const callee of callees) {
        if (!ts.isIdentifier(callee)) continue;

        const dependents = waiting.get(callee.text) ?? [];

        dependents.push(alias);
        waiting.set(callee.text, dependents);
      }
    }
  }

  for (let alias = queue.pop(); alias !== undefined; alias = queue.pop()) {
    if (aliases.has(alias)) continue;

    aliases.add(alias);

    for (const dependent of waiting.get(alias) ?? []) queue.push(dependent);
  }

  /** The literals that can be the `purpose` of an options object given to a seal call. */
  const optionsPurposes = (
    argument: ts.Expression,
    call: ts.Node,
    seen = new Set<string>(),
  ): ts.Expression[] => {
    const node = unwrap(argument);

    // An object picked by a conditional, `??`, `||` or `&&`, written in the call
    // or in a spread: every branch is read as the argument itself would be.
    if (ts.isConditionalExpression(node))
      return [
        ...optionsPurposes(node.whenTrue, call, seen),
        ...optionsPurposes(node.whenFalse, call, seen),
      ];

    if (ts.isBinaryExpression(node) && PICKS.has(node.operatorToken.kind))
      return [
        ...optionsPurposes(node.left, call, seen),
        ...optionsPurposes(node.right, call, seen),
      ];

    if (ts.isBinaryExpression(node) && ASSIGNMENT.has(node.operatorToken.kind))
      return optionsPurposes(node.right, call, seen);

    if (ts.isObjectLiteralExpression(node))
      return node.properties.flatMap((property) => {
        if (ts.isPropertyAssignment(property) && propertyName(property.name) === 'purpose')
          return literalsIn(property.initializer);

        if (ts.isGetAccessor(property) && propertyName(property.name) === 'purpose')
          return returned(property.body).flatMap((value) => literalsIn(value));

        return ts.isSpreadAssignment(property)
          ? optionsPurposes(property.expression, call, seen)
          : [];
      });

    if (!ts.isIdentifier(node) || seen.has(node.text)) return [];

    seen.add(node.text);

    return [
      ...(objects.get(node.text) ?? [])
        .filter((held) => visible(held, call))
        .flatMap((held) => optionsPurposes(held.value, call, seen)),
      ...(assigned.get(node.text) ?? [])
        .filter((held) => visible(held, call))
        .flatMap((held) => literalsIn(held.value)),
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
    }

    // A sealing call, a `new` of a sealing constructor or a tagged template of
    // a sealing tag, by name or through an alias.
    if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      if (isSealingCallee(node.expression)) {
        for (const argument of node.arguments ?? []) report(optionsPurposes(argument, node));
      }
    }

    if (ts.isTaggedTemplateExpression(node) && isSealingCallee(node.tag)) {
      if (ts.isTemplateExpression(node.template)) {
        for (const span of node.template.templateSpans)
          report(optionsPurposes(span.expression, node));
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

    // A renamed destructuring assignment default: `({ purpose: kind = 'x' } = o)`.
    // Inside a sealing call's arguments, keep matching any such property even when
    // wrapped in a helper, comma, spread or index expression.
    if (
      ts.isPropertyAssignment(node) &&
      ts.isObjectLiteralExpression(node.parent) &&
      (isDestructuringTarget(node.parent) || isInsideSealingCallArgument(node, isSealingCallee)) &&
      NAMED_VARIABLE.test(propertyName(node.name) ?? '') &&
      ts.isBinaryExpression(node.initializer) &&
      node.initializer.operatorToken.kind === ts.SyntaxKind.EqualsToken
    )
      report(literalsIn(node.initializer.right));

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
  // It parses every core source file, which takes over 5 s on the Windows runner.
  it('finds no purpose literal in the core outside the registry', { timeout: 30_000 }, () => {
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
      'a conditional of registry options in a seal call',
      'seal(flag ? { purpose: SEALED_PURPOSE.a } : { purpose: SEALED_PURPOSE.b });',
    ],
    ['a conditional with no literal in a spread', 'seal({ ...(given ?? base), token });'],
    ['a conditional options object in an unrelated call', "log(flag ? { purpose: 'x' } : base);"],
    [
      'a different function sealing an object (scope)',
      "function a() { const o = { purpose: 'conformance' }; store.put(o); } function b(o) { return seal(o); }",
    ],
    [
      'a different function decrypting a row (scope)',
      "function a(row) { row.purpose = 'conformance'; } function b(row) { return decrypt(row); }",
    ],
    ['a string method outside the list (a documented limit)', "tokens.redeemLink('x'.at(0), t);"],
    ['a split chain (a documented limit)', "tokens.redeemLink('x:y'.split(':').join('-'), t);"],
    ['a method by a string key (a documented limit)', "tokens.redeemLink('x'['trim'](), t);"],
    ['a global String (a documented limit)', "tokens.redeemLink(globalThis.String('x'), t);"],
    ['a raw call (a documented limit)', "tokens.redeemLink(String.raw({ raw: ['x'] }), t);"],
    ['this as the options object (a documented limit)', "this.purpose = 'x'; seal(this);"],
    [
      'an assignment in a nested function (a documented limit)',
      "const o = {}; function f() { o.purpose = 'x'; } seal(o);",
    ],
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
    ["a stored row's purpose with an assignment expression", "store.put({ purpose: kind = 'x' });"],
    [
      "a nested plain object's purpose with an assignment expression",
      "store.put({ inner: { purpose: kind = 'x' } });",
    ],
    [
      'a destructuring default value object with an assignment expression',
      "({ a = { purpose: kind = 'x' } } = o);",
    ],
    [
      'a renamed destructuring default value object with an assignment expression',
      "({ a: b = { purpose: kind = 'x' } } = o);",
    ],
    [
      'a for-of iterable with a plain object assignment expression',
      "for (const x of [{ purpose: kind = 'x' }]) {}",
    ],
    ['a sealing constructor with no arguments', 'new Seal();'],
    ['a non-sealing constructor', "new Foo({ purpose: 'x' });"],
    ['a non-sealing member constructor', "new vault.Foo({ purpose: 'x' });"],
    ['a non-sealing constructor with an assignment', "new Foo({ purpose: kind = 'x' });"],
    ['a non-sealing alias', "const f = foo; f({ purpose: 'x' });"],
    ['a non-sealing comma alias', "const f = (0, foo); f({ purpose: 'x' });"],
    ['a non-sealing logical alias', "const f = a ?? foo; f({ purpose: 'x' });"],
    ['a non-sealing parameter default', "function f(s = foo) { s({ purpose: 'x' }); }"],
    ['a seal call of an operand only', "const s = flag && other; s({ purpose: 'x' });"],
    ['a non-sealing alias of a store call', "const p = store.put; p({ purpose: 'x' });"],
    ['a non-sealing destructured alias', "const { put: p } = store; p({ purpose: 'x' });"],
    ['a non-sealing import rename', "import { put as p } from './x'; p({ purpose: 'x' });"],
    ['a non-sealing alias with an assignment', "const f = foo; f({ purpose: kind = 'x' });"],
    ['a non-sealing tagged template', "foo`${{ purpose: 'x' }}`;"],
    ['a non-sealing tagged template of an alias', "const f = foo; f`${{ purpose: 'x' }}`;"],
    ['a sealing tag with no object', 'seal`purpose x`;'],
    ['a sealing tag with a registry purpose', 'seal`${{ purpose: SEALED_PURPOSE.x }}`;'],
    [
      'an alias of a sealing callee with a registry purpose',
      'const s = seal; s({ purpose: SEALED_PURPOSE.x });',
    ],
    ['a new sealing callee with a registry purpose', 'new Seal({ purpose: SEALED_PURPOSE.x });'],
    [
      'a stored row put through a store alias',
      "const s = store; s.put({ purpose: 'conformance' });",
    ],
    [
      'an alias across modules (a documented limit)',
      "import { s } from './alias'; s({ purpose: 'x' });",
    ],
    [
      'an alias through a conditional (a documented limit)',
      "const s = flag ? seal : other; s({ purpose: 'x' });",
    ],
    ['seal.call (a documented limit)', "seal.call(null, { purpose: 'x' });"],
    ['seal.apply (a documented limit)', "seal.apply(null, [{ purpose: 'x' }]);"],
    [
      'an alias used through call (a documented limit)',
      "const s = seal; s.call(null, { purpose: 'x' });",
    ],
    ['an alias held on a member (a documented limit)', "o.s = seal; o.s({ purpose: 'x' });"],
    [
      'an array destructured alias (a documented limit)',
      "const [s] = [seal]; s({ purpose: 'x' });",
    ],
    ['an import equals alias (a documented limit)', "import s = vault.seal; s({ purpose: 'x' });"],
    ['an alias through an index (a documented limit)', "const s = [seal][0]; s({ purpose: 'x' });"],
    [
      'an alias held in an object (a documented limit)',
      "const o = { s: seal }; o.s({ purpose: 'x' });",
    ],
    [
      'a call through Reflect.apply (a documented limit)',
      "Reflect.apply(seal, null, [{ purpose: 'x' }]);",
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
    ['a chained assignment', "purpose = a = 'x';"],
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
    ['an options object assigned later', "let o; o = { purpose: 'x' }; seal(o);"],
    ['an options object with a fallback', "const o = given ?? { purpose: 'x' }; seal(o);"],
    ['a purpose getter in a seal call', "seal({ get purpose() { return 'x'; } });"],
    ['a prebuilt purpose getter', "const o = { get purpose() { return 'x'; } }; seal(o);"],
    [
      'an options object of an enclosing function',
      "function a() { const o = { purpose: 'x' }; return () => seal(o); }",
    ],
    ['a conditional options object in a seal call', "seal(flag ? { purpose: 'x' } : base);"],
    ['a fallback options object in a seal call', "seal(given ?? { purpose: 'x' });"],
    ['an or-picked options object in a seal call', "seal(given || { purpose: 'x' });"],
    ['an and-picked options object in a seal call', "seal(ok && { purpose: 'x' });"],
    ['a conditional options object in a spread', "seal({ ...(flag ? { purpose: 'x' } : {}), t });"],
    [
      'a fallback to a variable in a spread',
      "const base = { purpose: 'x' }; seal({ ...(given ?? base) });",
    ],
    [
      'a conditional naming a variable in a seal call',
      "const base = { purpose: 'x' }; seal(flag ? base : other);",
    ],
    ['a nested conditional in a seal call', "seal(a ? b : c ? { purpose: 'x' } : d);"],
    ['a conditional options object in a decrypt call', "decrypt(flag ? { purpose: 'x' } : base);"],
    ['a parenthesised conditional in a seal call', "seal((flag ? { purpose: 'x' } : base) as O);"],
    ['a renamed destructuring assignment default', "({ purpose: kind = 'x' } = o);"],
    [
      'a nested renamed destructuring assignment default',
      "({ inner: { purpose: kind = 'x' } } = o);",
    ],
    [
      'a nested renamed destructuring assignment default with an object default',
      "({ inner: { purpose: kind = 'x' } = {} } = o);",
    ],
    [
      'an array-nested renamed destructuring assignment default',
      "([{ purpose: kind = 'x' }] = list);",
    ],
    ['a for-of renamed destructuring default', "for ({ purpose: kind = 'x' } of list) {}"],
    ['an assignment expression as a seal purpose', "seal({ purpose: kind = 'x' });"],
    ['a parenthesised assignment as a seal purpose', "seal({ purpose: (kind = 'x') });"],
    ['a chained assignment as a seal purpose', "seal({ purpose: a = b = 'x' });"],
    ['a fallback assignment as a seal purpose', "seal({ purpose: kind ??= 'x' });"],
    [
      'a prebuilt options object with an assignment purpose',
      "const o = { purpose: kind = 'x' }; seal(o);",
    ],
    [
      'an assigned purpose with an inner assignment',
      "const o = {}; o.purpose = kind = 'x'; seal(o);",
    ],
    ['a purpose getter returning an assignment', "seal({ get purpose() { return kind = 'x'; } });"],
    ['an options object assigned inline in a seal call', "seal(o = { purpose: 'x' });"],
    ['an options object assigned inline in a spread', "seal({ ...(o = { purpose: 'x' }) });"],
    ['a purpose constant property with an assignment', "const MAP = { GRANT_PURPOSE: k = 'x' };"],
    [
      'a purpose map with a constant property assignment',
      "const TOKEN_PURPOSE = { GRANT_PURPOSE: k = 'x' };",
    ],
    [
      'a purpose map with a lowercase property assignment',
      "const purposes = { resetPurpose: k = 'x' };",
    ],
    [
      'a purpose list with a constant property assignment',
      "const PURPOSES = [{ GRANT_PURPOSE: k = 'x' }];",
    ],
    ['a comma-wrapped assignment object in a seal call', "seal((0, { purpose: k = 'x' }));"],
    ['a spread array assignment object in a seal call', "seal(...[{ purpose: k = 'x' }]);"],
    ['an indexed array assignment object in a seal call', "seal([{ purpose: k = 'x' }][0]);"],
    ['a helper-wrapped assignment object in a seal call', "seal(f({ purpose: k = 'x' }));"],
    [
      'an Object.assign assignment object in a seal call',
      "seal(Object.assign({}, { purpose: k = 'x' }));",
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
    ['a plain alias of a sealing callee', "const s = seal; s({ purpose: 'x' });"],
    ['a let alias of a sealing callee', "let s = seal; s({ purpose: 'x' });"],
    ['an alias of a member sealing callee', "const s = vault.seal; s({ purpose: 'x' });"],
    ['an alias of a parenthesised sealing callee', "const s = (seal as F); s({ purpose: 'x' });"],
    ['an alias chain', "const a = seal; const b = a; b({ purpose: 'x' });"],
    ['an alias assigned later', "let s; s = seal; s({ purpose: 'x' });"],
    ['an alias of a bound sealing callee', "const s = seal.bind(null); s({ purpose: 'x' });"],
    ['a destructured alias', "const { seal: s } = vault; s({ purpose: 'x' });"],
    ['a destructured alias with a string key', "const { 'seal': s } = vault; s({ purpose: 'x' });"],
    [
      'a destructured alias with a default',
      "const { seal: s = fallback } = vault; s({ purpose: 'x' });",
    ],
    ['a destructured assignment alias', "let s; ({ seal: s } = vault); s({ purpose: 'x' });"],
    ['an import rename alias', "import { seal as s } from './x'; s({ purpose: 'x' });"],
    ['an alias reassigned later', "let s = seal; s({ purpose: 'x' }); s = other;"],
    ['a prebuilt object given to an alias', "const s = seal; const o = { purpose: 'x' }; s(o);"],
    [
      'a conditional object given to an alias',
      "const s = seal; s(flag ? { purpose: 'x' } : base);",
    ],
    [
      'an alias in a nested function',
      "const s = seal; function f() { return s({ purpose: 'x' }); }",
    ],
    ['an assignment purpose given to an alias', "const s = seal; s({ purpose: kind = 'x' });"],
    [
      'a wrapped assignment purpose given to an alias',
      "const s = seal; s(f({ purpose: k = 'x' }));",
    ],
    ['an alias cycle that reaches seal', "const a = seal; let b = a; a = b; b({ purpose: 'x' });"],
    ['a parenthesised cast callee', "(seal as F)({ purpose: 'x' });"],
    ['a parenthesised member constructor', "new (vault.seal)({ purpose: 'x' });"],
    ['a comma alias', "const s = (0, seal); s({ purpose: 'x' });"],
    ['a nullish alias', "const s = other ?? seal; s({ purpose: 'x' });"],
    ['an or alias', "const s = other || seal; s({ purpose: 'x' });"],
    ['an and alias', "const s = flag && seal; s({ purpose: 'x' });"],
    ['a logical assignment alias', "let s; s ||= seal; s({ purpose: 'x' });"],
    ['a destructuring default alias', "const { s = seal } = o; s({ purpose: 'x' });"],
    ['a renamed destructuring default alias', "const { x: s = seal } = o; s({ purpose: 'x' });"],
    ['a parameter default alias', "function f(s = seal) { s({ purpose: 'x' }); }"],
    ['a constructed sealing callee', "new Seal({ purpose: 'x' });"],
    ['a constructed member sealing callee', "new vault.Sealer({ purpose: 'x' });"],
    ['a constructed encrypting callee', "new Encryptor({ purpose: 'x' });"],
    ['a constructed alias', "const S = Seal; new S({ purpose: 'x' });"],
    ['a constructed callee with a prebuilt object', "const o = { purpose: 'x' }; new Seal(o);"],
    ['a constructed callee with an assignment purpose', "new Seal({ purpose: kind = 'x' });"],
    ['a constructed callee with a wrapped assignment', "new Seal(f({ purpose: k = 'x' }));"],
    [
      'a constructed alias with an assignment purpose',
      "const S = Seal; new S({ purpose: kind = 'x' });",
    ],
    ['a tagged template of a sealing callee', "seal`${{ purpose: 'x' }}`;"],
    ['a tagged template of a member sealing callee', "vault.seal`${{ purpose: 'x' }}`;"],
    ['a tagged template of a sealing alias', "const s = seal; s`${{ purpose: 'x' }}`;"],
    ['a tagged template with text around the object', "seal`a ${{ purpose: 'x' }} b`;"],
    ['a tagged template with an assignment purpose', "seal`${{ purpose: kind = 'x' }}`;"],
    ['a tagged template with a wrapped assignment', "seal`${f({ purpose: k = 'x' })}`;"],
    ['a tagged template with a prebuilt object', "const o = { purpose: 'x' }; seal`${o}`;"],
    ['a tagged template with a conditional object', "seal`${flag ? { purpose: 'x' } : base}`;"],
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
    [
      'an options object picked by a conditional',
      "const o = flag ? { purpose: 'x' } : { purpose: 'y' }; seal(o);",
      2,
    ],
    [
      'both branches of a conditional options object in a seal call',
      "seal(flag ? { purpose: 'x' } : { purpose: 'y' });",
      2,
    ],
    [
      'every pick of a chained fallback in a seal call',
      "seal(a ?? { purpose: 'x' } ?? { purpose: 'y' });",
      2,
    ],
  ])('refuses every literal in %s', (_, code, count) => {
    expect(purposeLiterals(code)).toHaveLength(count);
  });

  it('resolves a long chain of aliases declared in reverse order in bounded time', () => {
    const chain = Array.from({ length: 20000 }, (_, i) => `const a${i + 1} = a${i};`).reverse();
    const code = [...chain, 'const a0 = seal;', "a20000({ purpose: 'x' });"].join('\n');
    const started = performance.now();

    expect(purposeLiterals(code)).toHaveLength(1);
    expect(performance.now() - started).toBeLessThan(5000);
  });
});
