// The audit reasons the library puts on a failure, a hook refusal or an
// audit event, read from the types of the source (A211). The source is
// packages/auth/src and the src of the tRPC, NestJS and Next.js adapters.
//
// What it follows: the reasons in `fail(code, reason)` (shared/errors.ts) and
// `refuse(reason, code)` (core/hooks.ts) calls, and in object literals
// written, returned, passed or cast where an `AuthFailure`, a `Refusal` or an
// `AuthEvent` is expected (as a member of a union, or what a promise resolves
// to, too). A value handed on to such a place is followed to the literals it
// is built from (through parentheses, casts, `await`, `a ? b : c`, `??`,
// `||`, a `const` and a spread) when its type brings a `reason`. It fails on
// any of those it cannot resolve. This loads the source with the TypeScript
// compiler and works out every string each reason it follows can be:
//
// - a type that is a string literal, a union of them, or a template literal
//   type: its literals, or its pattern (a `${string}` part matches anything);
// - a template expression: the pattern of its parts, each part evaluated the
//   same way, and a part that cannot be worked out matches anything;
// - `a ? b : c`, `a ?? b`, `a || b`: both sides;
// - a `const` with an initializer: the initializer;
// - a parameter: the argument at that position in every call of its function
//   (the plugins' `refused` helpers and every other pass-through), when the
//   function is only ever called; one also passed as a value (a callback)
//   has callers this cannot see;
// - `x.reason` of an `AuthFailure`, `Refusal` or `AuthEvent` (or a `Pick` of
//   one): nothing new, since that value was walked where it was written (a
//   failure re-coded keeps a reason that was checked where it was written);
// - `externalReason(value, fallback)`: the fallback; the value is a string
//   from outside the library that the guard keeps only when it is not
//   spelled like a code.
//
// A key is read by its text, so `reason`, `'reason'` and `['reason']` are
// the same key.
//
// Anything else it meets there (a plain `string` from somewhere this cannot
// follow, a value that brings a `reason` from a call or a parameter, a
// callback, a computed key that is not one known string, a spread of a
// record whose keys are not listed) is reported as unresolved, and the test
// fails on it: the fix is a literal type at its declaration, so the reasons
// stay enumerable. So is a `fail` or `refuse` an adapter imports from
// anywhere but the source, a door called with a spread at or before its
// reason, and a door used as a value (`fail.call`, `fail.apply`, `fail.bind`,
// or passed or stored), renamed imports included.
//
// Not followed: a value that reaches those types from a type without
// `reason`, unless it is an object literal (`const o: object = ...` then
// `o as AuthFailure`, a record or `Object.fromEntries(...)` cast to one, a
// value of a narrower type), and a reason changed after the object is built
// (`Object.assign(failure, ...)`, or a cast to a mutable shape and then
// `.reason =`). The fixtures in reason-walk/ are the shapes this once
// skipped; the test fails unless each is flagged.
// The device-code poll's own answer `reason` is not walked (it sits behind
// an RFC 8628 error, never a result code), but the audit event it writes is.
// An app's own hook reasons are the app's: `refuse` takes any string.
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const PACKAGE = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
// The compiler names files with forward slashes, on Windows too.
const ROOT = `${PACKAGE.replaceAll('\\', '/')}/`;
const SRC = `${ROOT}src/`;
const PACKAGES = ROOT.replace(/[^/]+\/$/u, '');

/** The adapters that write failures with the package's doors, walked with it. */
const ADAPTERS = ['auth-trpc', 'auth-nestjs', 'auth-nextjs'].map(
  (name) => `${PACKAGES}${name}/src/`,
);

/** Matches any run of characters inside a pattern. */
const ANY = Symbol('any');

type Part = string | typeof ANY;

/** One shape a reason can take: fixed text and runs of anything. */
export interface ReasonPattern {
  readonly parts: readonly Part[];
  /** Where the reason's text is written, `path:line`. */
  readonly at: string;
}

export interface AuditReasons {
  readonly patterns: readonly ReasonPattern[];
  /** Places where a reason comes from something the walk cannot follow. */
  readonly unresolved: readonly string[];
  /** How many reasons, door arguments and object literals, were walked. */
  readonly sinks: number;
}

/** The reason as plain text, when it has no run of anything. */
export function literalOf(pattern: ReasonPattern): string | undefined {
  return pattern.parts.every((part) => typeof part === 'string')
    ? pattern.parts.join('')
    : undefined;
}

/** The pattern as text, `*` for a run of anything. */
export function shapeOf(pattern: ReasonPattern): string {
  return pattern.parts.map((part) => (part === ANY ? '*' : part)).join('');
}

/** Whether `text` is a string the pattern can be. */
export function matches(pattern: ReasonPattern, text: string): boolean {
  const source = pattern.parts
    .map((part) => (part === ANY ? '[^]*' : part.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&')))
    .join('');

  return new RegExp(`^${source}$`, 'u').test(text);
}

function where(node: ts.Node): string {
  const file = node.getSourceFile();
  const { line } = file.getLineAndCharacterOfPosition(node.getStart());

  // `flows/login.ts` in packages/auth/src, `auth-trpc/src/errors.ts` in an
  // adapter, `tests/attacks/...` for a fixture.
  const path = file.fileName.startsWith(SRC)
    ? file.fileName.slice(SRC.length)
    : file.fileName.startsWith(ROOT)
      ? file.fileName.slice(ROOT.length)
      : file.fileName.slice(PACKAGES.length);

  return `${path}:${line + 1}`;
}

/** The values `node` hands on: returned, passed, stored or listed. */
function handedOn(node: ts.Node): ts.Expression[] {
  if (ts.isReturnStatement(node) || ts.isSpreadElement(node) || ts.isYieldExpression(node))
    return node.expression ? [node.expression] : [];

  if (ts.isArrowFunction(node)) return ts.isBlock(node.body) ? [] : [node.body];

  if (ts.isCallExpression(node) || ts.isNewExpression(node))
    return [...(node.arguments ?? [])].filter((argument) => !ts.isSpreadElement(argument));

  if (ts.isArrayLiteralExpression(node))
    return node.elements.filter((element) => !ts.isSpreadElement(element));

  if (ts.isShorthandPropertyAssignment(node)) return [node.name];

  if (
    ts.isVariableDeclaration(node) ||
    ts.isPropertyDeclaration(node) ||
    ts.isParameter(node) ||
    ts.isPropertyAssignment(node)
  )
    return node.initializer ? [node.initializer] : [];

  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken)
    return [node.right];

  return [];
}

function loadProgram(extra: readonly string[]): ts.Program {
  const config = ts.getParsedCommandLineOfConfigFile(
    join(PACKAGE, 'tsconfig.json'),
    {},
    { ...ts.sys, onUnRecoverableConfigFileDiagnostic: () => {} },
  );

  if (!config) throw new Error('packages/auth/tsconfig.json did not parse');

  const adapters = ADAPTERS.flatMap((dir) =>
    (ts.sys.readDirectory(dir, ['.ts']) ?? []).filter((name) => !name.endsWith('.d.ts')),
  );

  return ts.createProgram(
    [...config.fileNames.filter((name) => name.startsWith(SRC)), ...adapters, ...extra],
    {
      ...config.options,
      // The adapters import the package by name: read it from its source, so
      // their `fail` and `refuse` calls are the doors this walks (not the
      // built declarations). Its subpaths are the plugins and the top-level
      // entries.
      paths: {
        '@noctcore/auth': [`${SRC}index.ts`],
        '@noctcore/auth/*': [`${SRC}plugins/*/index.ts`, `${SRC}*.ts`],
      },
      experimentalDecorators: true,
    },
  );
}

/** Whether a file is one this walks: the package source or an adapter's. */
const isWalked = (name: string): boolean =>
  name.startsWith(SRC) || ADAPTERS.some((dir) => name.startsWith(dir));

/**
 * Walks `packages/auth/src` and the source of the tRPC, NestJS and Next.js
 * adapters. `extra` adds files (absolute paths) to walk with
 * it: the self-test passes the fixtures in `reason-walk/`, whose findings are
 * reported at `tests/attacks/reason-walk/<file>:<line>`.
 */
export function auditReasons(extra: readonly string[] = []): AuditReasons {
  const program = loadProgram(extra);
  const checker = program.getTypeChecker();
  const walked = new Set(extra.map((path) => path.replaceAll('\\', '/')));

  const sources = program
    .getSourceFiles()
    .filter((file) => isWalked(file.fileName) || walked.has(file.fileName));

  const callsOf = new Map<ts.Node, ts.CallExpression[]>();
  const objects: ts.ObjectLiteralExpression[] = [];
  const values: ts.Expression[] = [];
  const named = new Map<string, ts.Identifier[]>();
  const calls: ts.CallExpression[] = [];
  const casts: (ts.AsExpression | ts.TypeAssertion)[] = [];

  const declarationOf = (call: ts.CallExpression): ts.Node | undefined =>
    checker.getResolvedSignature(call)?.getDeclaration();

  for (const file of sources) {
    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node)) {
        const declaration = declarationOf(node);

        calls.push(node);

        if (declaration) callsOf.set(declaration, [...(callsOf.get(declaration) ?? []), node]);
      }

      if (ts.isObjectLiteralExpression(node)) objects.push(node);

      if (ts.isAsExpression(node) || ts.isTypeAssertionExpression(node)) casts.push(node);

      if (ts.isIdentifier(node)) named.set(node.text, [...(named.get(node.text) ?? []), node]);

      values.push(...handedOn(node));

      ts.forEachChild(node, visit);
    };

    visit(file);
  }

  const fileAt = (path: string): ts.SourceFile => {
    const file = sources.find((source) => source.fileName === SRC + path);

    if (!file) throw new Error(`no source file ${path}`);

    return file;
  };

  const functionIn = (path: string, name: string): ts.FunctionDeclaration => {
    const found = fileAt(path).statements.find(
      (s): s is ts.FunctionDeclaration =>
        ts.isFunctionDeclaration(s) && s.name?.text === name && s.body !== undefined,
    );

    if (!found) throw new Error(`${path} has no function ${name}`);

    return found;
  };

  const reasonOf = (path: string, name: string): ts.Node => {
    const found = fileAt(path)
      .statements.find(
        (s): s is ts.InterfaceDeclaration => ts.isInterfaceDeclaration(s) && s.name.text === name,
      )
      ?.members.find((m) => m.name !== undefined && m.name.getText() === 'reason');

    if (!found) throw new Error(`${path} ${name} has no reason`);

    return found;
  };

  const doors = [
    { fn: functionIn('shared/errors.ts', 'fail'), index: 1 },
    { fn: functionIn('core/hooks.ts', 'refuse'), index: 0 },
  ];

  const guard = functionIn('shared/errors.ts', 'externalReason');

  /**
   * The `reason` of a failure, of a hook refusal and of an audit event: each
   * value written into one is walked where it is written.
   */
  const forwarded = new Set([
    reasonOf('shared/errors.ts', 'AuthFailure'),
    reasonOf('core/hooks.ts', 'Refusal'),
    reasonOf('ports/audit.ts', 'AuthEvent'),
  ]);

  const isForwarded = (symbol: ts.Symbol | undefined): boolean => {
    const declarations = symbol?.declarations ?? [];

    return declarations.length > 0 && declarations.every((d) => forwarded.has(d));
  };

  /**
   * The object types a value of `type` can be: each member of a union or an
   * intersection, and what a promise of it resolves to.
   */
  const membersOf = (type: ts.Type, seen = new Set<ts.Type>()): ts.Type[] => {
    if (seen.has(type)) return [];

    seen.add(type);

    if (type.isUnionOrIntersection()) return type.types.flatMap((t) => membersOf(t, seen));

    const awaited = checker.getAwaitedType(type);

    return awaited && awaited !== type ? [type, ...membersOf(awaited, seen)] : [type];
  };

  /** Whether a value written where `type` is expected lands in a walked `reason`. */
  const carries = (type: ts.Type | undefined): boolean =>
    type !== undefined && membersOf(type).some((t) => isForwarded(t.getProperty('reason')));

  /**
   * Whether a value of `type` brings a `reason` the walk has not seen: one
   * not already typed as a walked `reason`, or a value of type `any`.
   */
  const bringsReason = (type: ts.Type): boolean =>
    membersOf(type).some((t) => {
      if (t.flags & (ts.TypeFlags.Any | ts.TypeFlags.Unknown)) return true;

      const reason = t.getProperty('reason');

      return reason !== undefined && !isForwarded(reason);
    });

  const unresolved: string[] = [];

  // A door imported from somewhere the walk did not read from source (an
  // adapter importing a subpath the paths above do not map): its calls
  // would not count as door calls, so its reasons would go unwalked.
  for (const call of calls) {
    if (!ts.isIdentifier(call.expression) || !['fail', 'refuse'].includes(call.expression.text))
      continue;

    const symbol = checker.getSymbolAtLocation(call.expression);

    if (!symbol || !(symbol.flags & ts.SymbolFlags.Alias)) continue;

    const declarations = checker.getAliasedSymbol(symbol).declarations ?? [];

    if (
      declarations.length === 0 ||
      declarations.some((d) => !isWalked(d.getSourceFile().fileName))
    )
      unresolved.push(`${where(call)} (a ${call.expression.text} not read from the source)`);
  }

  /** The variable a name refers to: in `{ reason }`, the `reason` in scope, not the property. */
  const valueOf = (node: ts.Identifier): ts.Symbol | undefined =>
    ts.isShorthandPropertyAssignment(node.parent) && node.parent.name === node
      ? checker.getShorthandAssignmentValueSymbol(node.parent)
      : checker.getSymbolAtLocation(node);

  /** The patterns of a type, or undefined when it is not made of string literals. */
  const ofType = (type: ts.Type): Part[][] | undefined => {
    if (type.isStringLiteral()) return [[type.value]];

    if (type.flags & ts.TypeFlags.TemplateLiteral) {
      const template = type as ts.TemplateLiteralType;
      let shapes: Part[][] = [[template.texts[0] ?? '']];

      template.types.forEach((inner, i) => {
        const options = ofType(inner) ?? [[ANY]];
        const text = template.texts[i + 1] ?? '';

        shapes = shapes.flatMap((shape) => options.map((option) => [...shape, ...option, text]));
      });

      return shapes;
    }

    if (type.isUnion()) {
      const all = type.types.map(ofType);

      return all.every((shapes) => shapes !== undefined) ? all.flat() : undefined;
    }

    return undefined;
  };

  /**
   * Every shape `node` can take, or undefined when it cannot be followed.
   * With `report`, a pass-through argument that cannot be followed is
   * recorded; inside a template it is not, since that part matches anything.
   */
  const evaluate = (
    node: ts.Expression,
    seen: ReadonlySet<ts.Node>,
    report: boolean,
  ): ReasonPattern[] | undefined => {
    if (seen.has(node)) return [];

    const next = new Set(seen).add(node);
    const typed = ofType(checker.getTypeAtLocation(node));

    if (typed) return typed.map((parts) => ({ parts, at: where(node) }));

    if (ts.isParenthesizedExpression(node) || ts.isAsExpression(node))
      return evaluate(node.expression, next, report);

    if (ts.isConditionalExpression(node)) return both(node.whenTrue, node.whenFalse, next, report);

    if (
      ts.isBinaryExpression(node) &&
      (node.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken ||
        node.operatorToken.kind === ts.SyntaxKind.BarBarToken)
    )
      return both(node.left, node.right, next, report);

    if (ts.isTemplateExpression(node)) {
      let shapes: ReasonPattern[] = [{ parts: [node.head.text], at: where(node) }];

      for (const span of node.templateSpans) {
        const options = evaluate(span.expression, next, false) ?? [
          { parts: [ANY], at: where(span) },
        ];

        shapes = shapes.flatMap((shape) =>
          options.map((option) => ({
            parts: [...shape.parts, ...option.parts, span.literal.text],
            at: shape.at,
          })),
        );
      }

      return shapes;
    }

    if (ts.isCallExpression(node) && declarationOf(node) === guard) {
      const fallback = node.arguments[1];

      return fallback ? evaluate(fallback, next, report) : undefined;
    }

    if (ts.isPropertyAccessExpression(node))
      return isForwarded(checker.getSymbolAtLocation(node.name)) ? [] : undefined;

    if (ts.isIdentifier(node)) return identifier(node, next, report);

    return undefined;
  };

  const identifier = (
    node: ts.Identifier,
    seen: ReadonlySet<ts.Node>,
    report: boolean,
  ): ReasonPattern[] | undefined => {
    const declaration = valueOf(node)?.valueDeclaration;

    if (
      declaration &&
      ts.isVariableDeclaration(declaration) &&
      declaration.initializer &&
      ts.getCombinedNodeFlags(declaration) & ts.NodeFlags.Const
    )
      return evaluate(declaration.initializer, seen, report);

    if (!declaration || !ts.isParameter(declaration)) return undefined;

    const fn = declaration.parent;
    const index = fn.parameters.indexOf(declaration);
    const calls = callsOf.get(fn) ?? [];

    // Passed as a value (a callback) rather than only called: some of its
    // callers are unknown.
    if (calls.length === 0 || usedAsValue(fn)) {
      if (report) unresolved.push(`${where(declaration)} (its function is passed as a value)`);

      return undefined;
    }

    const shapes: ReasonPattern[] = [];

    for (const call of calls) {
      const spreadBefore = call.arguments
        .slice(0, index + 1)
        .some((argument) => ts.isSpreadElement(argument));

      const argument = spreadBefore
        ? undefined
        : (call.arguments[index] ?? declaration.initializer);

      const found = argument ? evaluate(argument, seen, report) : undefined;

      if (!found) {
        if (!report) return undefined;

        unresolved.push(`${where(argument ?? call)} (into ${where(declaration)})`);
        continue;
      }

      shapes.push(...found);
    }

    return shapes;
  };

  /** The name a function is known by: its own, or the variable or property holding it. */
  const nameOf = (fn: ts.SignatureDeclaration): ts.Node | undefined => {
    if (ts.isFunctionDeclaration(fn) || ts.isMethodDeclaration(fn)) return fn.name;

    const holder = fn.parent;

    return (ts.isVariableDeclaration(holder) || ts.isPropertyAssignment(holder)) &&
      holder.initializer === fn
      ? holder.name
      : undefined;
  };

  /** The symbol a name refers to, through any import or re-export. */
  const targetOf = (node: ts.Identifier): ts.Symbol | undefined => {
    const symbol = checker.getSymbolAtLocation(node);

    return symbol && symbol.flags & ts.SymbolFlags.Alias
      ? checker.getAliasedSymbol(symbol)
      : symbol;
  };

  /**
   * Every reference to `fn` other than as the callee of a call (or in a
   * `typeof`, an import or an export): `fn.call`, `fn.bind`, `fn` passed or
   * stored. Renamed imports (`import { fail as door }`) are followed.
   */
  const valueUses = (fn: ts.SignatureDeclaration): ts.Identifier[] => {
    const name = nameOf(fn);

    if (!name || !ts.isIdentifier(name)) return [];

    const symbol = checker.getSymbolAtLocation(name);
    const names = [name.text];
    const found: ts.Identifier[] = [];

    for (let i = 0; i < names.length; i++)
      for (const use of named.get(names[i] ?? '') ?? []) {
        if (use === name || targetOf(use) !== symbol) continue;

        const specifier = use.parent;

        if (ts.isImportSpecifier(specifier) || ts.isExportSpecifier(specifier)) {
          if (!names.includes(specifier.name.text)) names.push(specifier.name.text);

          continue;
        }

        const callee =
          ts.isPropertyAccessExpression(use.parent) && use.parent.name === use ? use.parent : use;

        if (
          !(ts.isCallExpression(callee.parent) && callee.parent.expression === callee) &&
          !ts.isTypeQueryNode(use.parent)
        )
          found.push(use);
      }

    return found;
  };

  /** Whether `fn` is referred to anywhere other than as the callee of a call. */
  const usedAsValue = (fn: ts.SignatureDeclaration): boolean => valueUses(fn).length > 0;

  const both = (
    a: ts.Expression,
    b: ts.Expression,
    seen: ReadonlySet<ts.Node>,
    report: boolean,
  ): ReasonPattern[] | undefined => {
    const left = evaluate(a, seen, report);
    const right = evaluate(b, seen, report);

    return left && right ? [...left, ...right] : undefined;
  };

  const reasons: ts.Expression[] = [];

  for (const { fn, index } of doors) {
    for (const call of callsOf.get(fn) ?? []) {
      // `fail(...pair)`: the reason's position is not known.
      const spreadAt = call.arguments.findIndex((argument) => ts.isSpreadElement(argument));
      const argument = call.arguments[index];

      if (spreadAt !== -1 && spreadAt <= index)
        unresolved.push(`${where(call)} (a door called with a spread)`);
      else if (argument) reasons.push(argument);
    }

    // `fail.call`, `fail.apply`, `fail.bind`, or the door passed as a value:
    // its calls are not calls of the door, so their reasons are not seen.
    for (const use of valueUses(fn))
      unresolved.push(`${where(use)} (a door used as a value, not called)`);
  }

  const walkedObjects = new Set<ts.Node>();

  /**
   * A value written where a failure, a refusal or an event is expected,
   * followed to the object literals it is built from. Their `reason`s are
   * walked; a value that brings a reason from anywhere else is unresolved.
   */
  const follow = (node: ts.Expression, seen: ReadonlySet<ts.Node>): void => {
    if (seen.has(node)) return;

    const next = new Set(seen).add(node);

    // A literal, and the casts around one, are walked whatever their type
    // says: a cast through `object`, a `Pick` or `{ ok: false }` drops the
    // literal's `reason` from its type, and a computed key lists none.
    if (
      ts.isParenthesizedExpression(node) ||
      ts.isAsExpression(node) ||
      ts.isTypeAssertionExpression(node) ||
      ts.isSatisfiesExpression(node) ||
      ts.isNonNullExpression(node)
    )
      return follow(node.expression, next);

    if (ts.isObjectLiteralExpression(node)) return walkObject(node, next);

    if (!bringsReason(checker.getTypeAtLocation(node))) return;

    if (ts.isAwaitExpression(node)) return follow(node.expression, next);

    if (ts.isConditionalExpression(node)) {
      follow(node.whenTrue, next);

      return follow(node.whenFalse, next);
    }

    if (
      ts.isBinaryExpression(node) &&
      (node.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken ||
        node.operatorToken.kind === ts.SyntaxKind.BarBarToken)
    ) {
      follow(node.left, next);

      return follow(node.right, next);
    }

    const declaration = ts.isIdentifier(node) ? valueOf(node)?.valueDeclaration : undefined;

    if (
      declaration &&
      ts.isVariableDeclaration(declaration) &&
      declaration.initializer &&
      ts.getCombinedNodeFlags(declaration) & ts.NodeFlags.Const
    )
      return follow(declaration.initializer, next);

    unresolved.push(`${where(node)} (a reason from a value the walk cannot follow)`);
  };

  /**
   * The text of a property's key: `reason`, `'reason'` and `['reason']` are
   * all `reason`. Undefined for a computed key whose type is not one string
   * literal (or a unique symbol, which is never `reason`).
   */
  const keyOf = (name: ts.PropertyName): string | undefined => {
    if (!ts.isComputedPropertyName(name)) return name.text;

    const type = checker.getTypeAtLocation(name.expression);

    if (type.isStringLiteral() || type.isNumberLiteral()) return String(type.value);

    return type.flags & ts.TypeFlags.UniqueESSymbol ? '' : undefined;
  };

  const walkObject = (object: ts.ObjectLiteralExpression, seen: ReadonlySet<ts.Node>): void => {
    if (walkedObjects.has(object)) return;

    walkedObjects.add(object);

    for (const property of object.properties) {
      if (ts.isSpreadAssignment(property)) {
        // A record (`Record<string, string>`): its type lists no keys, so
        // one of them can be `reason`.
        if (
          membersOf(checker.getTypeAtLocation(property.expression)).some(
            (t) => t.getStringIndexType() !== undefined,
          )
        )
          unresolved.push(`${where(property)} (a spread of a record whose keys are not listed)`);
        else follow(property.expression, seen);

        continue;
      }

      const key = keyOf(property.name);

      if (key === undefined) {
        unresolved.push(`${where(property)} (a computed key the walk cannot name)`);
        continue;
      }

      if (key !== 'reason') continue;

      if (ts.isPropertyAssignment(property)) reasons.push(property.initializer);
      else if (ts.isShorthandPropertyAssignment(property)) reasons.push(property.name);
      else unresolved.push(where(property));
    }
  };

  // Offsets only compare within one file: a node elsewhere is never inside a door.
  const insideDoor = (node: ts.Node): boolean =>
    doors.some(
      ({ fn }) =>
        node.getSourceFile() === fn.getSourceFile() && node.pos >= fn.pos && node.end <= fn.end,
    );

  // A failure, refusal or event built outside a door: every object literal,
  // and every value handed on (returned, passed, assigned) where one is
  // expected, as a member of a union or inside a promise too.
  for (const node of [...objects, ...values]) {
    if (insideDoor(node) || !carries(checker.getContextualType(node))) continue;

    follow(node, new Set());
  }

  // A value cast to one (`x as AuthFailure`, through `unknown` too): the cast
  // names the type, so what is cast is followed the same way.
  for (const cast of casts)
    if (carries(checker.getTypeFromTypeNode(cast.type))) follow(cast.expression, new Set());

  const patterns: ReasonPattern[] = [];

  for (const reason of reasons) {
    const shapes = evaluate(reason, new Set(), true);

    if (shapes) patterns.push(...shapes);
    else unresolved.push(where(reason));
  }

  return { patterns, unresolved: [...new Set(unresolved)], sinks: reasons.length };
}
