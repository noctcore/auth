// The JSON schema of the account export the docs publish
// (public/schemas/account-export-v1.json) describes exactly the TypeScript
// type the package answers (`AccountExport` in
// packages/auth/src/ports/account-export.ts): the same fields, each required
// or not alike, of the same types, with no other field allowed. The type is
// read by the compiler; the schema by the small reader below, which knows
// only the keywords the file uses and fails on any other.
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'bun:test';
import {
  ACCOUNT_EXPORT_FORMAT,
  ACCOUNT_EXPORT_VERSION,
} from '../../packages/auth/src/ports/account-export';
import { EXPORT_TYPES, typeTree } from '../../packages/auth/tests/attacks/export-type-tree';
import type { TypeNode } from '../../packages/auth/tests/attacks/export-walk';
const SCHEMA_FILE = join(
  dirname(fileURLToPath(import.meta.url)),
  '../public/schemas/account-export-v1.json',
);

type Schema = Record<string, unknown>;

const schema = JSON.parse(readFileSync(SCHEMA_FILE, 'utf8')) as Schema;

const KNOWN = new Set([
  '$schema',
  '$id',
  '$defs',
  '$ref',
  'title',
  'description',
  'type',
  'const',
  'enum',
  'anyOf',
  'items',
  'properties',
  'required',
  'additionalProperties',
]);

function scalar(name: unknown, path: string): TypeNode {
  if (name === 'string' || name === 'number' || name === 'boolean' || name === 'null')
    return { kind: name };

  throw new Error(`${path}: type ${String(name)} is not read`);
}

function literal(value: unknown, path: string): TypeNode {
  if (value === null) return { kind: 'null' };
  if (typeof value === 'string' || typeof value === 'number') return { kind: 'literal', value };

  throw new Error(`${path}: ${JSON.stringify(value)} is not read`);
}

const union = (of: TypeNode[]): TypeNode => (of.length === 1 ? (of[0] as TypeNode) : { kind: 'union', of });

/** The type tree a schema describes. */
function nodeOf(node: Schema, path: string): TypeNode {
  for (const key of Object.keys(node))
    if (!KNOWN.has(key)) throw new Error(`${path}: the keyword ${key} is not read`);

  if (typeof node['$ref'] === 'string') {
    const name = node['$ref'].replace('#/$defs/', '');
    const target = (schema['$defs'] as Record<string, Schema>)[name];

    if (!target) throw new Error(`${path}: ${node['$ref']} points at nothing`);

    return nodeOf(target, `$defs.${name}`);
  }

  if ('const' in node) return literal(node['const'], path);
  if (Array.isArray(node['enum'])) return union(node['enum'].map((v) => literal(v, path)));
  if (Array.isArray(node['anyOf']))
    return union((node['anyOf'] as Schema[]).map((member, i) => nodeOf(member, `${path}.anyOf[${i}]`)));
  if (Array.isArray(node['type'])) return union(node['type'].map((t) => scalar(t, path)));

  if (node['type'] === 'array')
    return { kind: 'array', items: nodeOf(node['items'] as Schema, `${path}[]`) };

  if (node['type'] === 'object') {
    if (node['additionalProperties'] !== false)
      throw new Error(`${path}: an object must refuse other fields`);

    const required = new Set(node['required'] as string[]);
    const fields = node['properties'] as Record<string, Schema>;

    for (const name of required)
      if (!(name in fields)) throw new Error(`${path}: requires ${name}, which it does not describe`);

    const properties: Record<string, { optional: boolean; type: TypeNode }> = {};

    for (const [name, field] of Object.entries(fields))
      properties[name] = { optional: !required.has(name), type: nodeOf(field, `${path}.${name}`) };

    return { kind: 'object', properties };
  }

  return scalar(node['type'], path);
}

/** The tree with each union's members in one order, so two trees compare by content. */
function sorted(node: TypeNode): TypeNode {
  switch (node.kind) {
    case 'array':
      return { kind: 'array', items: sorted(node.items) };
    case 'union':
      return {
        kind: 'union',
        of: node.of.map(sorted).sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b))),
      };
    case 'object':
      return {
        kind: 'object',
        properties: Object.fromEntries(
          Object.entries(node.properties)
            .sort(([a], [b]) => a.localeCompare(b))
            .map(([name, p]) => [name, { optional: p.optional, type: sorted(p.type) }]),
        ),
      };
    default:
      return node;
  }
}

// One compiler run, at load: it takes seconds, longer than a test may.
const TYPE = sorted(typeTree(EXPORT_TYPES, 'AccountExport'));

describe('the published account export schema', () => {
  it('describes exactly the AccountExport type', () => {
    expect(sorted(nodeOf(schema, '$'))).toEqual(TYPE);
  });

  it('is the version and format the package writes, under the URL the docs serve', () => {
    const properties = schema['properties'] as Record<string, Schema>;

    expect(properties['format']).toEqual({ const: ACCOUNT_EXPORT_FORMAT });
    expect(properties['version']).toEqual({ const: ACCOUNT_EXPORT_VERSION });
    expect(schema['$id']).toBe(
      `https://noctcore.github.io/auth/schemas/account-export-v${ACCOUNT_EXPORT_VERSION}.json`,
    );
  });

  it('fails on a field the type does not hold, and on a field it leaves out', () => {
    const profile = (schema['$defs'] as Record<string, Schema>)['profile'] as Schema;
    const fields = profile['properties'] as Record<string, Schema>;

    fields['passwordHash'] = { type: 'string' };

    try {
      expect(sorted(nodeOf(schema, '$'))).not.toEqual(TYPE);
    } finally {
      delete fields['passwordHash'];
    }

    const kept = fields['emailVerified'];

    delete fields['emailVerified'];
    profile['required'] = ['email'];

    try {
      expect(sorted(nodeOf(schema, '$'))).not.toEqual(TYPE);
    } finally {
      fields['emailVerified'] = kept as Schema;
      profile['required'] = ['email', 'emailVerified'];
    }

    expect(sorted(nodeOf(schema, '$'))).toEqual(TYPE);
  });
});
