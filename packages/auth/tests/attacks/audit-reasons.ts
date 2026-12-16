// Every audit reason the library can put on a failure, read from the types of
// the source (A209).
//
// A reason reaches a failure through two doors: `fail(code, reason)`
// (shared/errors.ts) and a hook's `refuse(reason, code)` (core/hooks.ts). An
// object literal written as an `AuthFailure` or a `Refusal` anywhere else is
// a third, and is walked the same way. This loads the package with the
// TypeScript compiler and works out every string each reason can be:
//
// - a type that is a string literal, a union of them, or a template literal
//   type: its literals, or its pattern (a `${string}` part matches anything);
// - a template expression: the pattern of its parts, each part evaluated the
//   same way, and a part that cannot be worked out matches anything;
// - `a ? b : c`, `a ?? b`, `a || b`: both sides;
// - a `const` with an initializer: the initializer;
// - a parameter: the argument at that position in every call of its function
//   (the plugins' `refused` helpers and every other pass-through);
// - `x.reason` of an `AuthFailure` or `Refusal`: nothing new, since that value
//   came through a door, which this walks already (a failure re-coded keeps a
//   reason that was checked where it was written);
// - `externalReason(value, fallback)`: the fallback; the value is a string
//   from outside the library that the guard keeps only when it is not
//   spelled like a code.
//
// Anything else (a plain `string` from somewhere this cannot follow) is
// reported as unresolved, and the test fails on it: the fix is a literal type
// at its declaration, so the reasons stay enumerable. The device-code poll's
// `reason` is not walked: it sits behind an RFC 8628 error, never a result
// code. An app's own hook reasons are the app's: `refuse` takes any string.
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const PACKAGE = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
// The compiler names files with forward slashes, on Windows too.
const SRC = `${join(PACKAGE, 'src').replaceAll('\\', '/')}/`;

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

  return `${file.fileName.slice(SRC.length)}:${line + 1}`;
}

function loadProgram(): ts.Program {
  const config = ts.getParsedCommandLineOfConfigFile(
    join(PACKAGE, 'tsconfig.json'),
    {},
    { ...ts.sys, onUnRecoverableConfigFileDiagnostic: () => {} },
  );

  if (!config) throw new Error('packages/auth/tsconfig.json did not parse');

  return ts.createProgram(
    config.fileNames.filter((name) => name.startsWith(SRC)),
    config.options,
  );
}

export function auditReasons(): AuditReasons {
  const program = loadProgram();
  const checker = program.getTypeChecker();
  const sources = program.getSourceFiles().filter((file) => file.fileName.startsWith(SRC));
  const callsOf = new Map<ts.Node, ts.CallExpression[]>();
  const objects: ts.ObjectLiteralExpression[] = [];

  const declarationOf = (call: ts.CallExpression): ts.Node | undefined =>
    checker.getResolvedSignature(call)?.getDeclaration();

  for (const file of sources) {
    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node)) {
        const declaration = declarationOf(node);

        if (declaration) callsOf.set(declaration, [...(callsOf.get(declaration) ?? []), node]);
      }

      if (ts.isObjectLiteralExpression(node)) objects.push(node);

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

  /** The `reason` of a failure and of a hook refusal: written only through a door. */
  const forwarded = new Set([
    reasonOf('shared/errors.ts', 'AuthFailure'),
    reasonOf('core/hooks.ts', 'Refusal'),
  ]);

  const isForwarded = (symbol: ts.Symbol | undefined): boolean => {
    const declarations = symbol?.declarations ?? [];

    return declarations.length > 0 && declarations.every((d) => forwarded.has(d));
  };

  const unresolved: string[] = [];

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
    const declaration = checker.getSymbolAtLocation(node)?.valueDeclaration;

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

    // Passed as a value (a callback) rather than called: its callers are unknown.
    if (calls.length === 0) return undefined;

    const shapes: ReasonPattern[] = [];

    for (const call of calls) {
      const argument = call.arguments[index] ?? declaration.initializer;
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

  for (const { fn, index } of doors)
    for (const call of callsOf.get(fn) ?? []) {
      const argument = call.arguments[index];

      if (argument) reasons.push(argument);
    }

  // A failure or refusal built as an object literal outside a door.
  for (const object of objects) {
    if (doors.some(({ fn }) => object.pos >= fn.pos && object.end <= fn.end)) continue;

    const contextual = checker.getContextualType(object);

    for (const property of object.properties) {
      if (property.name?.getText() !== 'reason') continue;

      const symbol =
        contextual?.getProperty('reason') ?? checker.getSymbolAtLocation(property.name);

      if (!isForwarded(symbol) && !isForwarded(checker.getSymbolAtLocation(property.name)))
        continue;

      if (ts.isPropertyAssignment(property)) reasons.push(property.initializer);
      else if (ts.isShorthandPropertyAssignment(property)) reasons.push(property.name);
      else unresolved.push(where(property));
    }
  }

  const patterns: ReasonPattern[] = [];

  for (const reason of reasons) {
    const shapes = evaluate(reason, new Set(), true);

    if (shapes) patterns.push(...shapes);
    else unresolved.push(where(reason));
  }

  return { patterns, unresolved: [...new Set(unresolved)], sinks: reasons.length };
}
