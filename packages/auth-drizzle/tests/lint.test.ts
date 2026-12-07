// Proves the raw SQL lint rule (scripts/eslint/no-raw-sql-variable.js) refuses
// `sql.raw` and `unsafe` with anything but a string literal, and leaves bound
// parameters, escaped identifiers and fixed fragments alone. The repo's lint
// runs it over this whole package.
import { readdirSync, readFileSync } from 'node:fs';
import { Linter } from 'eslint';
import tseslint from 'typescript-eslint';
import { describe, expect, it } from 'vitest';

import { noRawSqlVariable } from '../../../scripts/eslint/no-raw-sql-variable.js';

const linter = new Linter();

const config: Linter.Config[] = [
  {
    files: ['**/*.ts'],
    languageOptions: { parser: tseslint.parser, ecmaVersion: 2022, sourceType: 'module' },
    rules: { 'no-restricted-syntax': ['error', ...noRawSqlVariable] },
  },
];

const MESSAGE =
  'Bind values with the sql template (or sql.identifier for a name); sql.raw and unsafe take only a string literal.';

function errors(code: string): string[] {
  return linter.verify(code, config, 'store.ts').map((m) => m.message);
}

describe('the raw SQL lint rule', () => {
  it.each([
    ['a bound parameter', 'db.select().from(t).where(sql`${t.id} = ${id}`);'],
    ['an escaped identifier', 'sql`excluded.${sql.identifier(name)}`;'],
    ['a fixed fragment', "sql.raw('now()');"],
    ['a literal for unsafe', "client.unsafe('select 1');"],
    ['an unrelated raw property', 'const r = response.raw;'],
  ])('allows %s', (_, code) => {
    expect(errors(code)).toEqual([]);
  });

  it.each([
    ['a variable', 'sql.raw(column);'],
    ['a template with a value', 'sql.raw(`select * from ${table}`);'],
    ['a template without one', 'sql.raw(`now()`);'],
    ['a concatenation', "sql.raw('select ' + column);"],
    ['a call result', 'sql.raw(build());'],
    ['no argument at all', 'sql.raw();'],
    ['raw taken without a call', 'const splice = sql.raw;'],
    ['postgres.js unsafe with a variable', 'client.unsafe(text, params);'],
    ['raw on another receiver', 'drizzleSql.raw(text);'],
  ])('refuses %s', (_, code) => {
    expect(errors(code)).toContain(MESSAGE);
  });

  it('finds no raw SQL in the package source', () => {
    const dir = new URL('../src/', import.meta.url);

    for (const name of readdirSync(dir)) {
      const text = readFileSync(new URL(name, dir), 'utf8');

      expect(linter.verify(text, config, name), name).toEqual([]);
    }
  });
});
