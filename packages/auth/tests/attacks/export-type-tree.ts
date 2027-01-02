// The type tree of the account export's document type, read by the
// TypeScript compiler: A241 walks it for secret field names, and the docs
// site compares the published JSON schema with it
// (site/scripts/account-export-schema.test.ts). It loads the compiler and
// reads files, so the tests import it only where files can be read
// (`hasLocalFilesAndSockets`).
import { join, resolve } from 'node:path';
import ts from 'typescript';

import type { TypeNode } from './export-walk';
import { PACKAGE_DIR } from './package-dir';

/** The file the export's document type is declared in. */
export const EXPORT_TYPES = join(resolve(PACKAGE_DIR), 'src/ports/account-export.ts');

/** The type tree of the exported type `name` in `file`, read by the compiler. */
export function typeTree(file: string, name: string): TypeNode {
  return typeTrees(file, [name])[0] as TypeNode;
}

/** The type trees of the exported types `names` in `file`, from one compiler run. */
export function typeTrees(file: string, names: readonly string[]): TypeNode[] {
  const program = ts.createProgram([file], {
    strict: true,
    exactOptionalPropertyTypes: true,
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    noEmit: true,
  });

  const checker = program.getTypeChecker();
  const source = program.getSourceFile(file);

  if (!source) throw new Error(`${file} did not load`);

  const exported = checker.getExportsOfModule(checker.getSymbolAtLocation(source) as ts.Symbol);

  return names.map((name) => {
    const symbol = exported.find((s) => s.name === name);

    if (!symbol) throw new Error(`${file} exports no ${name}`);

    return nodeOf(checker, checker.getDeclaredTypeOfSymbol(symbol), new Set());
  });
}

function nodeOf(checker: ts.TypeChecker, type: ts.Type, seen: Set<ts.Type>): TypeNode {
  if (type.flags & ts.TypeFlags.String) return { kind: 'string' };
  if (type.flags & ts.TypeFlags.Number) return { kind: 'number' };
  if (type.flags & ts.TypeFlags.Boolean) return { kind: 'boolean' };
  if (type.flags & ts.TypeFlags.Null) return { kind: 'null' };
  if (type.isStringLiteral() || type.isNumberLiteral())
    return { kind: 'literal', value: type.value };

  if (type.isUnion()) {
    const members = type.types.filter((t) => !(t.flags & ts.TypeFlags.Undefined));
    const booleans = members.filter((t) => t.flags & ts.TypeFlags.BooleanLiteral);
    const rest = members.filter((t) => !(t.flags & ts.TypeFlags.BooleanLiteral));

    const of = [
      ...(booleans.length === 2 ? [{ kind: 'boolean' } as const] : []),
      ...rest.map((t) => nodeOf(checker, t, seen)),
    ];

    if (booleans.length === 1) throw new Error('a lone boolean literal is not read');

    return of.length === 1 ? (of[0] as TypeNode) : { kind: 'union', of };
  }

  if (checker.isArrayType(type)) {
    const [item] = checker.getTypeArguments(type as ts.TypeReference);

    if (!item) throw new Error('an array without an item type');

    return { kind: 'array', items: nodeOf(checker, item, seen) };
  }

  if (type.flags & (ts.TypeFlags.Object | ts.TypeFlags.Intersection)) {
    if (seen.has(type)) throw new Error(`${checker.typeToString(type)} refers to itself`);

    const inner = new Set(seen).add(type);
    const properties: Record<string, { optional: boolean; type: TypeNode }> = {};

    for (const property of checker.getPropertiesOfType(type)) {
      const declaration = property.valueDeclaration ?? property.declarations?.[0];

      if (!declaration) throw new Error(`${property.name} has no declaration`);

      properties[property.name] = {
        optional: (property.flags & ts.SymbolFlags.Optional) !== 0,
        type: nodeOf(checker, checker.getTypeOfSymbolAtLocation(property, declaration), inner),
      };
    }

    return { kind: 'object', properties };
  }

  throw new Error(`a type the walk does not read: ${checker.typeToString(type)}`);
}
