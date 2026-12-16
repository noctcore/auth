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
//
// It also pairs each reason with the result codes it is answered under (the
// troubleshooting rows are checked against the pairs). Every failure the
// source writes (a `fail` call, an object literal with a `reason`, a `code`
// or a spread written where a failure is expected, and any object literal
// outside the bodies of `fail` and `refuse` whose own type has a `code` and
// a `reason`, such as one held in an untyped `const` and then returned; a
// refusal only where a failure is built from it) is worked out as code and
// reason together: a parameter is read from each call of its function,
// the same call for every parameter; a failure read from a call
// (`parsed.reason`, `refusal.code`) is followed into the returns of the
// function called, or of the class method behind an interface member, with
// one choice for every read of one value; a spread (`{ ...parsed, code }`)
// through the failure it copies, the keys written after it laid over it; a
// `let` through its initializer and its `=` assignments,
// `const { a, ...rest } = failure` through `failure`, a string through the
// returns of the function that makes it, and `x === 'a' ? b : c` decided
// when both sides are known. So a reason is paired with the code it is
// written with and with every code a flow re-codes it to.
//
// The pairs are an over-approximation: a string the walk does not trace to
// where it is built is read from its declared type (every member of a
// union), and an `if` around a `return` is not read, so a reason can be
// paired with a code its own path never reaches. The docs test trims such
// pairs with a reviewed list (NOT_ANSWERED in
// site/scripts/result-codes.test.ts), each entry checked against the code.
//
// A refusal (`refuse`, a `Refusal` literal) is paired only where a failure
// is built from it: a hook called from a hook list (`for (const hook of
// core.hooks.loginChallenge)`, or a list handed to `firstRefusal`) answers
// the refusals of the hooks registered on that list in an object literal
// typed `HookInput` (a spread in one of a literal written in place, or of
// `a ? { ... } : { ... }`, included), and an app hook's (any reason at any
// code; "a hook refusal" on the page). Anything it cannot follow there is
// reported as unpaired, and the tests fail on it: a callback, a list it
// cannot name, an interface method no class implements, a string of a type
// that is not made of literals, a failure behind a type parameter (also
// awaited, as in `Promise<T>`), `unknown`, `any` or `object`, a loop
// variable (`for (let x of list)`) or a
// `let` never given a value, and a spread of hooks that is no literal
// written in place. A template part it cannot follow matches anything, as
// above. The one reviewed exception is RECODED_BY_EVERY_CALLER: its calls
// are listed (`recodedCalls`), and each caller must hold the result in a
// `const` and read its reason only after fixed text in a template, or it is
// unpaired. Not checked: that a failure written with a code ever reaches the
// client with that code, and a failure handed on through a type with no
// `code` and `reason` (a cast from `object`, as above). The fixtures in
// reason-walk/pairs/ are the shapes it follows or must report.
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

/** A hook's own reason or code (the app's or a plugin's): the walk cannot list them. */
const HOOK = Symbol('hook');

type Part = string | typeof ANY | typeof HOOK;

/** One shape a reason can take: fixed text and runs of anything. */
export interface ReasonPattern {
  readonly parts: readonly Part[];
  /** Where the reason's text is written, `path:line`. */
  readonly at: string;
}

/** A reason and the result code a flow answers it under. */
export interface ReasonPair {
  /** The result code; undefined for a hook's refusal, answered at the code the hook chose. */
  readonly code: string | undefined;
  /** The reason; undefined for a hook's refusal (any reason the app or a plugin hook writes). */
  readonly reason: ReasonPattern | undefined;
  /** Where the failure or refusal carrying it is written, `path:line`. */
  readonly at: string;
}

export interface AuditReasons {
  readonly patterns: readonly ReasonPattern[];
  /** Every reason with each code it is answered under. */
  readonly pairs: readonly ReasonPair[];
  /** Failures whose code or reason the pairing cannot follow. */
  readonly unpaired: readonly string[];
  /**
   * Each call of a RECODED_BY_EVERY_CALLER function: `path name` of the
   * function it is in, and the fixed text the caller puts before its reason.
   */
  readonly recodedCalls: readonly string[];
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
  return pattern.parts.map((part) => (typeof part === 'string' ? part : '*')).join('');
}

/** Whether `text` is a string the pattern can be. */
export function matches(pattern: ReasonPattern, text: string): boolean {
  const source = pattern.parts
    .map((part) =>
      typeof part === 'string' ? part.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&') : '[^]*',
    )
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
  const classes: ts.ClassDeclaration[] = [];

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

      if (ts.isClassDeclaration(node)) classes.push(node);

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

  const failDoor = functionIn('shared/errors.ts', 'fail');
  const refuseDoor = functionIn('core/hooks.ts', 'refuse');

  const doors = [
    { fn: failDoor, index: 1 },
    { fn: refuseDoor, index: 0 },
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
  /** Every door call and object literal a reason is written in, for the pairing. */
  const written: ts.Expression[] = [];

  for (const { fn, index } of doors) {
    for (const call of callsOf.get(fn) ?? []) {
      // `fail(...pair)`: the reason's position is not known.
      const spreadAt = call.arguments.findIndex((argument) => ts.isSpreadElement(argument));
      const argument = call.arguments[index];

      if (spreadAt !== -1 && spreadAt <= index)
        unresolved.push(`${where(call)} (a door called with a spread)`);
      else if (argument) {
        reasons.push(argument);
        written.push(call);
      }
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

    // Paired with its code: a literal with a `reason`, a `code` or a spread
    // (`{ ...parsed, code: 'forbidden' }` re-codes the failure it copies).
    if (
      object.properties.some(
        (p) =>
          ts.isSpreadAssignment(p) ||
          (p.name !== undefined && ['reason', 'code'].includes(keyOf(p.name) ?? '')),
      )
    )
      written.push(object);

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

  // A failure literal built where no failure is expected (held in an untyped
  // `const`, then returned): its reason was walked where it was written, so
  // the walk above stops at it, but its code is paired. Any object literal
  // whose own type has a `code` and a `reason` (written or spread), outside
  // the bodies of `fail` and `refuse`, is pushed for pairing; a `Refusal`
  // literal is then paired only where a failure is built from it.
  for (const object of objects)
    if (
      !insideDoor(object) &&
      !walkedObjects.has(object) &&
      membersOf(checker.getTypeAtLocation(object)).some(
        (t) => t.getProperty('code') !== undefined && t.getProperty('reason') !== undefined,
      )
    )
      written.push(object);

  const patterns: ReasonPattern[] = [];

  for (const reason of reasons) {
    const shapes = evaluate(reason, new Set(), true);

    if (shapes) patterns.push(...shapes);
    else unresolved.push(where(reason));
  }

  const recoded = RECODED_BY_EVERY_CALLER.map(({ path, name }) => functionIn(path, name));

  const { pairs, unpaired } = pairReasons({
    checker,
    written,
    callsOf,
    declarationOf,
    usedAsValue,
    valueOf,
    ofType,
    membersOf,
    keyOf,
    fail: failDoor,
    refuse: refuseDoor,
    guard,
    objects,
    recoded,
    classes,
  });

  // The callers of a RECODED_BY_EVERY_CALLER function: each holds the
  // result in a `const`, reads its reason only after fixed text in a
  // template (`session_${view.reason}`), and reads it nowhere else as a
  // failure (only `view.ok`, or `view` where the type says it succeeded).
  // Anything else is unpaired.
  const recodedCalls: string[] = [];

  for (const fn of recoded) {
    if (usedAsValue(fn)) unpaired.push(`${where(fn)} (a re-coded function used as a value)`);

    for (const call of callsOf.get(fn) ?? []) {
      const holder = call.parent;
      const caller = ts.findAncestor(holder, (n) => isFunction(n) && nameOf(n) !== undefined);

      if (
        !ts.isVariableDeclaration(holder) ||
        !ts.isIdentifier(holder.name) ||
        !(ts.getCombinedNodeFlags(holder) & ts.NodeFlags.Const) ||
        !caller ||
        !isFunction(caller)
      ) {
        unpaired.push(`${where(call)} (a re-coded failure the walk cannot follow)`);
        continue;
      }

      const symbol = checker.getSymbolAtLocation(holder.name);
      const prefixes = new Set<string>();

      const visit = (n: ts.Node): void => {
        if (ts.isIdentifier(n) && n !== holder.name && checker.getSymbolAtLocation(n) === symbol) {
          const access = ts.isPropertyAccessExpression(n.parent) ? n.parent : undefined;
          const span = access?.parent;
          const template = span?.parent;

          if (
            access?.name.text === 'reason' &&
            span &&
            ts.isTemplateSpan(span) &&
            template &&
            ts.isTemplateExpression(template)
          ) {
            const index = template.templateSpans.indexOf(span);

            const before =
              index === 0
                ? template.head.text
                : (template.templateSpans[index - 1]?.literal.text ?? '');

            if (before.length > 0) prefixes.add(before);
            else unpaired.push(`${where(n)} (a re-coded reason read with no prefix)`);
          } else if (
            access?.name.text !== 'ok' &&
            membersOf(checker.getTypeAtLocation(n)).some((t) => t.getProperty('reason'))
          )
            unpaired.push(`${where(n)} (a re-coded failure read as it is)`);
        }

        ts.forEachChild(n, visit);
      };

      visit(caller);

      if (prefixes.size === 0)
        unpaired.push(`${where(call)} (a re-coded failure whose reason is never read)`);

      recodedCalls.push(
        `${where(call).replace(/:\d+$/u, '')} ${nameOf(caller)?.getText()} ${[...prefixes].join(' ')}`,
      );
    }
  }

  return {
    patterns,
    unresolved: [...new Set(unresolved)],
    sinks: reasons.length,
    pairs,
    unpaired: [...new Set(unpaired)],
    recodedCalls,
  };
}

/**
 * Functions whose failures every caller answers under a reason of its own:
 * their reasons are paired only with the codes the callers write, not with
 * the code they are written with. Reviewed: each caller is named.
 */
const RECODED_BY_EVERY_CALLER = [
  {
    path: 'shared/frozen.ts',
    name: 'tryFrozenView',
    why: 'frozenUser answers `user_<cause>`, AuthCore.readOnlySession and the api-keys and device-code plugins `session_<cause>`',
  },
] as const;

/** A choice made while pairing one failure: kept so every read of it agrees. */
interface Binding {
  /** The node the choice belongs to: dropped when the walk leaves a call into it. */
  readonly scope: ts.Node;
  readonly value: unknown;
}

type Choices = ReadonlyMap<unknown, Binding>;

interface Outcome<T> {
  readonly value: T;
  readonly choices: Choices;
}

interface Failure {
  readonly code: ReasonPattern;
  readonly reason: ReasonPattern;
}

interface PairInputs {
  readonly checker: ts.TypeChecker;
  readonly written: readonly ts.Expression[];
  readonly callsOf: ReadonlyMap<ts.Node, readonly ts.CallExpression[]>;
  readonly declarationOf: (call: ts.CallExpression) => ts.Node | undefined;
  readonly usedAsValue: (fn: ts.SignatureDeclaration) => boolean;
  readonly valueOf: (node: ts.Identifier) => ts.Symbol | undefined;
  readonly ofType: (type: ts.Type) => Part[][] | undefined;
  readonly membersOf: (type: ts.Type) => ts.Type[];
  readonly keyOf: (name: ts.PropertyName) => string | undefined;
  readonly fail: ts.FunctionDeclaration;
  readonly refuse: ts.FunctionDeclaration;
  readonly guard: ts.FunctionDeclaration;
  /** Every object literal of the walked source, for the hooks each one registers. */
  readonly objects: readonly ts.ObjectLiteralExpression[];
  /** The functions of RECODED_BY_EVERY_CALLER. */
  readonly recoded: readonly ts.FunctionDeclaration[];
  /** Every class of the walked source, for the methods behind an interface. */
  readonly classes: readonly ts.ClassDeclaration[];
}

const inside = (node: ts.Node, scope: ts.Node): boolean =>
  node.getSourceFile() === scope.getSourceFile() && node.pos >= scope.pos && node.end <= scope.end;

type FunctionLike = ts.SignatureDeclaration & { readonly body?: ts.Node | undefined };

const isFunction = (node: ts.Node): node is FunctionLike =>
  ts.isFunctionDeclaration(node) ||
  ts.isMethodDeclaration(node) ||
  ts.isFunctionExpression(node) ||
  ts.isArrowFunction(node);

/** What a function returns: its `return`s and an arrow's expression body, not a nested function's. */
function returnsOf(fn: FunctionLike): ts.Expression[] {
  const body = fn.body;

  if (!body) return [];

  if (!ts.isBlock(body)) return [body as ts.Expression];

  const found: ts.Expression[] = [];

  const visit = (node: ts.Node): void => {
    if (isFunction(node) || ts.isClassLike(node)) return;

    if (ts.isReturnStatement(node) && node.expression) found.push(node.expression);

    ts.forEachChild(node, visit);
  };

  ts.forEachChild(body, visit);

  return found;
}

/**
 * Pairs each failure and hook refusal the source writes that it follows (see
 * the header for what it does not) with the result
 * code it is answered under: the code it is written with, and the code of
 * every failure or refusal built from it (`fail(code, x.reason)`, or a code
 * read from another failure). A failure read from a call is followed into
 * the function's returns, a parameter to the argument of each call, and a
 * value read twice (`refusal.code` and `refusal.reason`) is one choice, so a
 * code and a reason are paired only as they are written together.
 */
function pairReasons(inputs: PairInputs): { pairs: ReasonPair[]; unpaired: string[] } {
  const { checker, callsOf, declarationOf, valueOf, ofType, membersOf } = inputs;
  const unpaired: string[] = [];

  /**
   * Whether a value of `type` can be a failure: an `AuthFailure`, a
   * `Refusal`, or any other object with a `code` and a `reason` (a helper's
   * own refusal shape), followed to where it is built the same way.
   */
  const isFailureType = (type: ts.Type): boolean =>
    membersOf(type).some(
      (t) => t.getProperty('code') !== undefined && t.getProperty('reason') !== undefined,
    );

  /**
   * Whether `type` (or a member of it, once awaited) is a type parameter, a
   * conditional type such as `Awaited<T>`, `unknown`, `any` or `object`.
   */
  const opaque = (type: ts.Type): boolean =>
    membersOf(checker.getAwaitedType(type) ?? type).some(
      (t) =>
        (t.flags &
          (ts.TypeFlags.TypeParameter |
            ts.TypeFlags.Conditional |
            ts.TypeFlags.Unknown |
            ts.TypeFlags.Any |
            ts.TypeFlags.NonPrimitive)) !==
        0,
    );

  /** Runs `read` without reporting what it cannot follow. */
  const quietly = <T>(read: () => T): T => {
    const mark = unpaired.length;
    const found = read();

    unpaired.length = mark;

    return found;
  };

  const choose = (choices: Choices, key: unknown, scope: ts.Node, value: unknown): Choices =>
    new Map(choices).set(key, { scope, value });

  /** Back out of a call into `fn`: its own choices go, the ones from before come back. */
  const leave = (after: Choices, before: Choices, fn: ts.Node): Choices => {
    const left = new Map(after);

    for (const [key, binding] of after) if (inside(binding.scope, fn)) left.delete(key);

    for (const [key, binding] of before) if (inside(binding.scope, fn)) left.set(key, binding);

    return left;
  };

  const pattern = (parts: Part[], node: ts.Node): ReasonPattern => ({ parts, at: where(node) });

  /** The variable an access path starts from: `verdict` in `verdict.reason`. */
  const rootOf = (node: ts.Expression): ts.Node | undefined => {
    let root = node;

    while (ts.isPropertyAccessExpression(root)) root = root.expression;

    return ts.isIdentifier(root) ? valueOf(root)?.valueDeclaration : undefined;
  };

  /** A string from its type: each literal one choice, the same for every read of one path. */
  const typed = (node: ts.Expression, choices: Choices): Outcome<ReasonPattern>[] | undefined => {
    const shapes = ofType(checker.getTypeAtLocation(node));

    if (!shapes) return undefined;

    const root =
      ts.isIdentifier(node) || ts.isPropertyAccessExpression(node) ? rootOf(node) : undefined;

    if (!root || shapes.length < 2)
      return shapes.map((parts) => ({ value: pattern(parts, node), choices }));

    const key = `${root.getSourceFile().fileName}:${root.pos}:${node.getText()}`;
    const bound = choices.get(key);

    if (bound) return [{ value: bound.value as ReasonPattern, choices }];

    return shapes.map((parts) => {
      const value = pattern(parts, node);

      return { value, choices: choose(choices, key, root, value) };
    });
  };

  /**
   * A parameter's value: the argument at its position in the call the walk
   * is in, or in each call of its function. `callers unknown` when its
   * function is also passed as a value or never called.
   */
  const parameter = <T>(
    declaration: ts.ParameterDeclaration,
    choices: Choices,
    next: (argument: ts.Expression, choices: Choices) => Outcome<T>[] | undefined,
  ): Outcome<T>[] | undefined | 'callers unknown' => {
    const fn = declaration.parent;
    const index = fn.parameters.indexOf(declaration);
    const bound = choices.get(fn)?.value as ts.CallExpression | undefined;
    const calls = bound ? [bound] : (callsOf.get(fn) ?? []);

    if (calls.length === 0 || (!bound && inputs.usedAsValue(fn))) return 'callers unknown';

    const found: Outcome<T>[] = [];

    for (const call of calls) {
      const spread = call.arguments.slice(0, index + 1).some((a) => ts.isSpreadElement(a));
      const argument = spread ? undefined : (call.arguments[index] ?? declaration.initializer);

      if (!argument) {
        unpaired.push(`${where(call)} (an argument the walk cannot place)`);

        return undefined;
      }

      const outcomes = next(argument, bound ? choices : choose(choices, fn, fn, call));

      if (!outcomes) return undefined;

      found.push(...outcomes);
    }

    return found;
  };

  /**
   * Whether two strings are the same: known when both are literals, or when
   * one is a literal the other's pattern cannot be.
   */
  const same = (a: ReasonPattern, b: ReasonPattern): boolean | undefined => {
    const x = literalOf(a);
    const y = literalOf(b);

    if (x !== undefined && y !== undefined) return x === y;

    if (x !== undefined && !matches(b, x)) return false;

    if (y !== undefined && !matches(a, y)) return false;

    return undefined;
  };

  /** Whether a condition holds, when both sides of `===` or `!==` are literals; undefined when it cannot tell. */
  const decide = (
    condition: ts.Expression,
    choices: Choices,
    seen: ReadonlySet<ts.Node>,
  ): Outcome<boolean | undefined>[] => {
    const node = ts.isParenthesizedExpression(condition) ? condition.expression : condition;
    const kind = ts.isBinaryExpression(node) ? node.operatorToken.kind : undefined;

    const equal =
      kind === ts.SyntaxKind.EqualsEqualsEqualsToken || kind === ts.SyntaxKind.EqualsEqualsToken;

    const unequal =
      kind === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
      kind === ts.SyntaxKind.ExclamationEqualsToken;

    if (!ts.isBinaryExpression(node) || (!equal && !unequal))
      return [{ value: undefined, choices }];

    // Read quietly: a side the walk cannot follow only means both branches.
    const left = quietly(() => text(node.left, choices, seen));
    const found: Outcome<boolean | undefined>[] = [];

    for (const l of left ?? []) {
      const right = quietly(() => text(node.right, l.choices, seen));

      if (!right) found.push({ value: undefined, choices: l.choices });

      for (const r of right ?? []) {
        found.push({
          value:
            same(l.value, r.value) === undefined ? undefined : same(l.value, r.value) === equal,
          choices: r.choices,
        });
      }
    }

    return left ? found : [{ value: undefined, choices }];
  };

  /** Both sides of a list of options; undefined when one cannot be followed. */
  const all = <T>(
    options: readonly { node: ts.Expression; choices: Choices }[],
    next: (node: ts.Expression, choices: Choices) => Outcome<T>[] | undefined,
  ): Outcome<T>[] | undefined => {
    const found: Outcome<T>[] = [];

    for (const option of options) {
      const outcomes = next(option.node, option.choices);

      if (!outcomes) return undefined;

      found.push(...outcomes);
    }

    return found;
  };

  /** The branches of `a ? b : c` the condition allows. */
  const branches = (
    node: ts.ConditionalExpression,
    choices: Choices,
    seen: ReadonlySet<ts.Node>,
  ): { node: ts.Expression; choices: Choices }[] =>
    decide(node.condition, choices, seen).flatMap(({ value, choices: decided }) => [
      ...(value === false ? [] : [{ node: node.whenTrue, choices: decided }]),
      ...(value === true ? [] : [{ node: node.whenFalse, choices: decided }]),
    ]);

  const unwrap = (node: ts.Expression): ts.Expression | undefined =>
    ts.isParenthesizedExpression(node) ||
    ts.isAsExpression(node) ||
    ts.isTypeAssertionExpression(node) ||
    ts.isSatisfiesExpression(node) ||
    ts.isNonNullExpression(node)
      ? node.expression
      : undefined;

  const isOr = (node: ts.Expression): node is ts.BinaryExpression =>
    ts.isBinaryExpression(node) &&
    (node.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken ||
      node.operatorToken.kind === ts.SyntaxKind.BarBarToken);

  /**
   * The values a variable holds: a `const`'s initializer, or a `let`'s
   * initializer and every value assigned to it with `=` in its scope.
   * Undefined when it is not a variable, it is a loop's (`for (let x of
   * list)`: the loop gives it values no `=` shows), or a `let` is written any
   * other way (`+=`, a destructuring assignment) or never given a value.
   */
  const valuesOf = (node: ts.Identifier): ts.Expression[] | undefined => {
    const symbol = valueOf(node);
    const declaration = symbol?.valueDeclaration;

    if (
      !declaration ||
      !ts.isVariableDeclaration(declaration) ||
      !ts.isIdentifier(declaration.name) ||
      ts.isForOfStatement(declaration.parent.parent) ||
      ts.isForInStatement(declaration.parent.parent)
    )
      return undefined;

    if (ts.getCombinedNodeFlags(declaration) & ts.NodeFlags.Const)
      return declaration.initializer ? [declaration.initializer] : undefined;

    const scope = ts.findAncestor(
      declaration,
      (n) => ts.isBlock(n) || ts.isSourceFile(n) || isFunction(n),
    );

    const values = declaration.initializer ? [declaration.initializer] : [];
    let followed = scope !== undefined;

    const visit = (n: ts.Node): void => {
      if (
        ts.isIdentifier(n) &&
        n !== declaration.name &&
        checker.getSymbolAtLocation(n) === symbol
      ) {
        const parent = n.parent;

        if (ts.isBinaryExpression(parent) && parent.left === n) {
          if (parent.operatorToken.kind === ts.SyntaxKind.EqualsToken) values.push(parent.right);
          else if (
            parent.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
            parent.operatorToken.kind <= ts.SyntaxKind.LastAssignment
          )
            followed = false;
        } else if (
          ts.isPrefixUnaryExpression(parent) ||
          ts.isPostfixUnaryExpression(parent) ||
          ts.isArrayLiteralExpression(parent) ||
          ts.isShorthandPropertyAssignment(parent) ||
          (ts.isPropertyAssignment(parent) &&
            ts.isObjectLiteralExpression(parent.parent) &&
            ts.isBinaryExpression(parent.parent.parent))
        )
          followed = false;
      }

      ts.forEachChild(n, visit);
    };

    if (scope) visit(scope);

    return followed && values.length > 0 ? values : undefined;
  };

  /**
   * What `const { a, ...rest } = value` copies into `rest`: `value`, when the
   * names taken out are neither `code` nor `reason`.
   */
  const restOf = (declaration: ts.Declaration): ts.Expression | undefined => {
    if (!ts.isBindingElement(declaration) || !declaration.dotDotDotToken) return undefined;

    const binding = declaration.parent;
    const variable = binding.parent;

    if (
      !ts.isObjectBindingPattern(binding) ||
      !ts.isVariableDeclaration(variable) ||
      !variable.initializer ||
      !(ts.getCombinedNodeFlags(variable) & ts.NodeFlags.Const)
    )
      return undefined;

    const taken = binding.elements.map((element) =>
      (element.propertyName ?? element.name).getText(),
    );

    return taken.includes('code') || taken.includes('reason') ? undefined : variable.initializer;
  };

  /** Every string a reason or a code can be, with the choices behind each. */
  const text = (
    node: ts.Expression,
    choices: Choices,
    seen: ReadonlySet<ts.Node>,
  ): Outcome<ReasonPattern>[] | undefined => {
    if (seen.has(node)) return [];

    const next = new Set(seen).add(node);
    const inner = unwrap(node);

    if (inner) return text(inner, choices, next);

    if (ts.isStringLiteralLike(node)) return [{ value: pattern([node.text], node), choices }];

    if (ts.isConditionalExpression(node))
      return all(branches(node, choices, next), (taken, c) => text(taken, c, next));

    if (isOr(node))
      return all(
        [
          { node: node.left, choices },
          { node: node.right, choices },
        ],
        (side, c) => text(side, c, next),
      );

    if (ts.isTemplateExpression(node)) {
      let shapes: Outcome<ReasonPattern>[] = [{ value: pattern([node.head.text], node), choices }];

      for (const span of node.templateSpans)
        shapes = shapes.flatMap((shape) =>
          // A part the walk cannot follow matches anything, as in the reason walk.
          (
            quietly(() => text(span.expression, shape.choices, next)) ?? [
              { value: pattern([ANY], span), choices: shape.choices },
            ]
          ).map((option) => ({
            value: {
              parts: [...shape.value.parts, ...option.value.parts, span.literal.text],
              at: shape.value.at,
            },
            choices: option.choices,
          })),
        );

      return shapes;
    }

    if (ts.isCallExpression(node) && declarationOf(node) === inputs.guard) {
      const fallback = node.arguments[1];

      return fallback ? text(fallback, choices, next) : undefined;
    }

    if (node.kind === ts.SyntaxKind.NullKeyword) return [];

    if (ts.isIdentifier(node)) {
      const values = valuesOf(node);

      if (values)
        return all(
          values.map((value) => ({ node: value, choices })),
          (value, c) => text(value, c, next),
        );

      const declaration = valueOf(node)?.valueDeclaration;

      if (declaration && ts.isParameter(declaration)) {
        const found = parameter(declaration, choices, (argument, c) => text(argument, c, next));

        // Callers the walk cannot see: the parameter's type bounds what they pass.
        if (found !== 'callers unknown') return found;
      }
    }

    // A string a function returns: each of its returns, with its parameters bound to this call.
    if (ts.isCallExpression(node) && !isFailureType(checker.getTypeAtLocation(node))) {
      const bodies = bodiesOf(node);

      if (bodies.length > 0) return enter(node, bodies, choices, next, text);
    }

    // `x.reason` and `x.code` of a failure: each failure `x` can be, one choice for every read.
    if (
      ts.isPropertyAccessExpression(node) &&
      (node.name.text === 'reason' || node.name.text === 'code') &&
      isFailureType(checker.getTypeAtLocation(node.expression))
    ) {
      const field = node.name.text;

      const root = ts.isIdentifier(node.expression)
        ? valueOf(node.expression)?.valueDeclaration
        : undefined;

      const bound = root && choices.get(root);

      if (bound) return [{ value: (bound.value as Failure)[field], choices }];

      return failures(node.expression, choices, next)?.map(({ value, choices: c }) => ({
        value: value[field],
        choices: root ? choose(c, root, root, value) : c,
      }));
    }

    const found = typed(node, choices);

    if (!found) unpaired.push(`${where(node)} (a string the walk cannot follow)`);

    return found;
  };

  /** Every failure a value can be: the code and the reason it is answered with. */
  const failures = (
    node: ts.Expression,
    choices: Choices,
    seen: ReadonlySet<ts.Node>,
  ): Outcome<Failure>[] | undefined => {
    if (seen.has(node)) return [];

    const next = new Set(seen).add(node);
    const inner = unwrap(node) ?? (ts.isAwaitExpression(node) ? node.expression : undefined);

    if (inner) return failures(inner, choices, next);

    if (ts.isConditionalExpression(node))
      return all(branches(node, choices, next), (taken, c) => failures(taken, c, next));

    if (isOr(node))
      return all(
        [
          { node: node.left, choices },
          { node: node.right, choices },
        ],
        (side, c) => failures(side, c, next),
      );

    if (ts.isObjectLiteralExpression(node)) return written(node, choices, next);

    const type = checker.getTypeAtLocation(node);

    // A type that hides what it holds (a type parameter, `unknown`, `any`,
    // `object`): it can be a failure the walk cannot see, so it is reported.
    if (opaque(type)) {
      unpaired.push(`${where(node)} (a failure behind a type the walk cannot read)`);

      return undefined;
    }

    // Only what can be a failure: `null`, `ok(...)` and the like add nothing.
    if (!isFailureType(type)) return [];

    if (ts.isCallExpression(node)) return called(node, choices, next);

    if (ts.isIdentifier(node)) {
      const values = valuesOf(node);

      if (values)
        return all(
          values.map((value) => ({ node: value, choices })),
          (value, c) => failures(value, c, next),
        );

      const declaration = valueOf(node)?.valueDeclaration;
      const rest = declaration && restOf(declaration);

      if (rest) return failures(rest, choices, next);

      const found =
        declaration && ts.isParameter(declaration)
          ? parameter(declaration, choices, (argument, c) => failures(argument, c, next))
          : undefined;

      if (found === 'callers unknown' || found === undefined) {
        unpaired.push(`${where(node)} (a failure from a value the walk cannot follow)`);

        return undefined;
      }

      return found;
    }

    unpaired.push(`${where(node)} (a failure the walk cannot follow)`);

    return undefined;
  };

  /** A failure or refusal written as an object literal: its `code` and `reason`, over any spread failure. */
  const written = (
    object: ts.ObjectLiteralExpression,
    choices: Choices,
    seen: ReadonlySet<ts.Node>,
  ): Outcome<Failure>[] | undefined => {
    // An audit event (no `code`, nothing spread): no code to pair with.
    if (
      !object.properties.some(
        (p) =>
          ts.isSpreadAssignment(p) || (p.name !== undefined && inputs.keyOf(p.name) === 'code'),
      )
    )
      return [];

    let found: Outcome<Partial<Failure>>[] = [{ value: {}, choices }];

    for (const property of object.properties) {
      if (ts.isSpreadAssignment(property)) {
        const spread = failures(property.expression, choices, seen);

        if (!spread) return undefined;

        if (spread.length > 0)
          found = found.flatMap((sofar) =>
            spread.map((s) => ({ value: { ...sofar.value, ...s.value }, choices: s.choices })),
          );

        continue;
      }

      const key = property.name ? inputs.keyOf(property.name) : undefined;

      if (key !== 'code' && key !== 'reason') continue;

      const value = ts.isPropertyAssignment(property)
        ? property.initializer
        : ts.isShorthandPropertyAssignment(property)
          ? property.name
          : undefined;

      if (!value) {
        unpaired.push(`${where(property)} (a ${key} the walk cannot read)`);

        return undefined;
      }

      const read: Outcome<Partial<Failure>>[] = [];

      for (const sofar of found) {
        const options = text(value, sofar.choices, seen);

        if (!options) return undefined;

        read.push(
          ...options.map((o) => ({
            value: { ...sofar.value, [key]: o.value },
            choices: o.choices,
          })),
        );
      }

      found = read;
    }

    // A spread of something that is not a failure: no code to pair with.
    return found.flatMap(({ value, choices: c }) =>
      value.code && value.reason
        ? [{ value: { code: value.code, reason: value.reason }, choices: c }]
        : [],
    );
  };

  /** A failure a call answers: a door's, a hook's, or what the function called returns. */
  const called = (
    call: ts.CallExpression,
    choices: Choices,
    seen: ReadonlySet<ts.Node>,
  ): Outcome<Failure>[] | undefined => {
    const declaration = declarationOf(call);

    const door =
      declaration === inputs.fail
        ? { fn: inputs.fail, code: 0, reason: 1 }
        : declaration === inputs.refuse
          ? { fn: inputs.refuse, code: 1, reason: 0 }
          : undefined;

    if (door) {
      const spread = call.arguments.some((a) => ts.isSpreadElement(a));
      const code = call.arguments[door.code] ?? door.fn.parameters[door.code]?.initializer;
      const reason = call.arguments[door.reason];

      if (spread || !code || !reason) {
        unpaired.push(`${where(call)} (a door call the walk cannot read)`);

        return undefined;
      }

      return all([{ node: code, choices }], (c, cc) => text(c, cc, seen))?.flatMap((c) =>
        (text(reason, c.choices, seen) ?? []).map((r) => ({
          value: { code: c.value, reason: r.value },
          choices: r.choices,
        })),
      );
    }

    // A hook taken from a hook list: the refusals of the hooks registered
    // on that list, and an app hook's (any reason, at any code).
    const seams = hookSeams(call, choices);

    if (seams === 'unknown') {
      unpaired.push(`${where(call)} (a hook from a list the walk cannot name)`);

      return undefined;
    }

    if (seams) return all(seams, (seam, c) => registeredAt(seam, call, c, seen));

    const bodies = bodiesOf(call);

    if (bodies.length === 0) {
      unpaired.push(`${where(call)} (a failure from a call the walk cannot follow)`);

      return undefined;
    }

    return enter(call, bodies, choices, seen, failures);
  };

  /** The functions a call runs: its own, or the methods behind an interface member. */
  const bodiesOf = (call: ts.CallExpression): FunctionLike[] => {
    const declaration = declarationOf(call);

    if (!declaration) return [];

    return isFunction(declaration) && declaration.body
      ? [declaration]
      : implementations(declaration);
  };

  /** What `call` answers: each return of each function it runs, its parameters bound to the call. */
  const enter = <T>(
    call: ts.CallExpression,
    bodies: readonly FunctionLike[],
    choices: Choices,
    seen: ReadonlySet<ts.Node>,
    read: (
      node: ts.Expression,
      choices: Choices,
      seen: ReadonlySet<ts.Node>,
    ) => Outcome<T>[] | undefined,
  ): Outcome<T>[] | undefined => {
    const found: Outcome<T>[] = [];

    for (const body of bodies) {
      if (seen.has(body)) continue;

      const inner = new Set(seen).add(body);
      const entered = choose(choices, body, body, call);

      const outcomes = all(
        returnsOf(body).map((node) => ({ node, choices: entered })),
        (node, c) => read(node, c, inner),
      );

      if (!outcomes) return undefined;

      found.push(
        ...outcomes.map((o) => ({ value: o.value, choices: leave(o.choices, choices, body) })),
      );
    }

    return found;
  };

  /**
   * The hook lists a call of a hook reads from: `hook(...)` where `hook` is
   * taken from a list (`for (const hook of core.hooks.loginChallenge)`, or
   * from a parameter `firstRefusal` is handed `core.hooks.X` in). Undefined
   * for any other call; `unknown` for a list the walk cannot name. Each list
   * is one option, held as the property access that names it.
   */
  const hookSeams = (
    call: ts.CallExpression,
    choices: Choices,
  ): { node: ts.Expression; choices: Choices }[] | 'unknown' | undefined => {
    const declaration = declarationOf(call);

    if (declaration && isFunction(declaration) && declaration.body) return undefined;

    const callee = ts.isIdentifier(call.expression)
      ? valueOf(call.expression)?.valueDeclaration
      : undefined;

    const loop = callee?.parent?.parent;

    if (!callee || !loop || !ts.isForOfStatement(loop)) return undefined;

    const list = (node: ts.Expression, c: Choices): Outcome<ts.Expression>[] | undefined => {
      if (
        ts.isPropertyAccessExpression(node) &&
        checker.getTypeAtLocation(node.expression).aliasSymbol?.name === 'HookLists'
      )
        return [{ value: node, choices: c }];

      const declared = ts.isIdentifier(node) ? valueOf(node)?.valueDeclaration : undefined;
      const found = declared && ts.isParameter(declared) ? parameter(declared, c, list) : undefined;

      return found === 'callers unknown' ? undefined : found;
    };

    const found = list(loop.expression, choices);

    return found ? found.map(({ value, choices: c }) => ({ node: value, choices: c })) : 'unknown';
  };

  /**
   * The hooks registered on each list: every value an object of type
   * `HookInput` (what a plugin and the core hand in) gives a list's name,
   * one by one when it is an array.
   */
  const registrations = new Map<string, ts.Expression[]>();

  const registered = new Set<ts.Node>();

  const register = (object: ts.ObjectLiteralExpression): void => {
    if (registered.has(object)) return;

    registered.add(object);

    for (const property of object.properties) {
      // A spread of a literal written in place registers its hooks (each
      // branch of `a ? { ... } : {}`); of anything else, hooks the walk
      // cannot list.
      if (ts.isSpreadAssignment(property)) {
        const spread = (node: ts.Expression): void => {
          const inner = unwrap(node);

          if (inner) spread(inner);
          else if (ts.isObjectLiteralExpression(node)) register(node);
          else if (ts.isConditionalExpression(node)) {
            spread(node.whenTrue);
            spread(node.whenFalse);
          } else unpaired.push(`${where(property)} (a spread of hooks the walk cannot list)`);
        };

        spread(property.expression);

        continue;
      }

      const key = property.name ? inputs.keyOf(property.name) : undefined;

      if (!key) {
        unpaired.push(`${where(property)} (a hook list the walk cannot name)`);
        continue;
      }

      const value = ts.isPropertyAssignment(property)
        ? property.initializer
        : ts.isShorthandPropertyAssignment(property)
          ? property.name
          : ts.isMethodDeclaration(property)
            ? (property as unknown as ts.Expression)
            : undefined;

      const values = value && ts.isArrayLiteralExpression(value) ? [...value.elements] : [value];

      registrations.set(key, [
        ...(registrations.get(key) ?? []),
        ...values.map((v) => v ?? (property as unknown as ts.Expression)),
      ]);
    }
  };

  for (const object of inputs.objects) {
    const type = checker.getContextualType(object);

    if (type && membersOf(type).some((t) => t.aliasSymbol?.name === 'HookInput')) register(object);
  }

  /** The function a registered hook is: written in place, or named. */
  const hookFunction = (value: ts.Expression): FunctionLike | undefined => {
    if (isFunction(value)) return value;

    const declaration = ts.isIdentifier(value) ? valueOf(value)?.valueDeclaration : undefined;

    if (declaration && isFunction(declaration)) return declaration;

    return declaration &&
      ts.isVariableDeclaration(declaration) &&
      declaration.initializer &&
      ts.getCombinedNodeFlags(declaration) & ts.NodeFlags.Const &&
      isFunction(declaration.initializer)
      ? declaration.initializer
      : undefined;
  };

  /** The refusals a call of a hook from `list` answers: each registered hook's, and an app hook's. */
  const registeredAt = (
    list: ts.Expression,
    call: ts.CallExpression,
    choices: Choices,
    seen: ReadonlySet<ts.Node>,
  ): Outcome<Failure>[] | undefined => {
    const name = ts.isPropertyAccessExpression(list) ? list.name.text : '';

    const found: Outcome<Failure>[] = [
      { value: { code: pattern([HOOK], call), reason: pattern([HOOK], call) }, choices },
    ];

    for (const value of registrations.get(name) ?? []) {
      const fn = hookFunction(value);

      if (!fn) {
        unpaired.push(`${where(value)} (a ${name} hook the walk cannot follow)`);

        return undefined;
      }

      const outcomes = enter(call, [fn], choices, seen, failures);

      if (!outcomes) return undefined;

      found.push(...outcomes);
    }

    return found;
  };

  /**
   * The methods that implement an interface member: the same name in each
   * class of the walked source that `implements` the interface (the plugins
   * reach the core through `PluginContext`, which `AuthCore` implements).
   */
  const implementations = (member: ts.Node): FunctionLike[] => {
    const owner = member.parent;

    if (
      !(ts.isMethodSignature(member) || ts.isPropertySignature(member)) ||
      !ts.isInterfaceDeclaration(owner)
    )
      return [];

    const name = member.name.getText();
    const symbol = checker.getSymbolAtLocation(owner.name);

    return inputs.classes
      .filter((c) =>
        (c.heritageClauses ?? []).some(
          (clause) =>
            clause.token === ts.SyntaxKind.ImplementsKeyword &&
            clause.types.some((t) => {
              const target = checker.getSymbolAtLocation(t.expression);

              return (
                target !== undefined &&
                (target === symbol ||
                  (target.flags & ts.SymbolFlags.Alias &&
                    checker.getAliasedSymbol(target) === symbol))
              );
            }),
        ),
      )
      .flatMap((c) =>
        c.members.filter(
          (m): m is ts.MethodDeclaration =>
            ts.isMethodDeclaration(m) && m.name.getText() === name && m.body !== undefined,
        ),
      );
  };

  const pairs: ReasonPair[] = [];

  for (const node of inputs.written) {
    // A refusal is answered where a flow builds a failure from it (a hook
    // list's call is followed to the hooks registered on it): only failures
    // are answers.
    if (
      inputs.recoded.some((fn) => inside(node, fn)) ||
      (ts.isCallExpression(node) && declarationOf(node) === inputs.refuse) ||
      (ts.isObjectLiteralExpression(node) &&
        node.properties.some((p) => p.name !== undefined && inputs.keyOf(p.name) === 'refuse'))
    )
      continue;

    const outcomes = failures(node, new Map(), new Set());

    if (!outcomes) {
      unpaired.push(`${where(node)} (a failure the walk cannot pair with its code)`);
      continue;
    }

    for (const { value } of outcomes)
      pairs.push({
        code: literalOf(value.code),
        reason: value.reason.parts.includes(HOOK) ? undefined : value.reason,
        at: where(node),
      });
  }

  return { pairs, unpaired };
}
