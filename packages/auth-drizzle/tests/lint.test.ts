// Proves the raw SQL lint rule (scripts/eslint/no-raw-sql-variable.js) refuses
// `sql.raw` and `unsafe` with anything but a string literal, however they are
// reached, and `execute` with anything that may be a string; and leaves bound
// parameters, escaped identifiers and fixed fragments alone. The repo's lint
// runs it over this whole package; the site is outside the repo's lint, so
// the last test runs it over the guide's Drizzle samples here.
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
  'Bind values with the sql template (or sql.identifier for a name); sql.raw, unsafe and execute take only a sql template or a string literal.';

function errors(code: string): string[] {
  return linter.verify(code, config, 'store.ts').map((m) => m.message);
}

describe('the raw SQL lint rule', () => {
  it.each([
    ['a bound parameter', 'db.select().from(t).where(sql`${t.id} = ${id}`);'],
    ['an escaped identifier', 'sql`excluded.${sql.identifier(name)}`;'],
    ['a fixed fragment', "sql.raw('now()');"],
    ['a fixed fragment through a computed key', "sql['raw']('now()');"],
    ['a literal for unsafe', "client.unsafe('select 1');"],
    ['execute with a sql template', 'db.execute(sql`select ${id}`);'],
    ['execute with a sql call', 'db.execute(sql.join([a, b], sql`, `));'],
    ['execute with a literal', "db.execute('select 1');"],
    ['a prepared statement run with no argument', 'stmt.execute();'],
    ['an unrelated property', 'const r = response.rawBody;'],
    ['an object with a raw key', 'const o = { raw: 1 };'],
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
    ['raw on another receiver', 'drizzleSql.raw(text);'],
    ['raw on an alias held in a variable', 'const q = sql; const splice = q.raw; splice(v);'],
    ['raw through a computed string key', "sql['raw'](v);"],
    ['raw through a computed template key', 'sql[`raw`](v);'],
    ['raw taken through a computed key', "const splice = sql['raw'];"],
    ['raw destructured', 'const { raw } = sql;'],
    ['raw destructured and renamed', 'const { raw: splice } = sql;'],
    ['raw destructured through a string key', "const { 'raw': splice } = sql;"],
    ['raw destructured in a parameter', 'function f({ raw }) { return raw(v); }'],
    ['postgres.js unsafe with a variable', 'client.unsafe(text, params);'],
    ['unsafe through a computed key', "client['unsafe'](v);"],
    ['unsafe taken without a call', 'const run = client.unsafe;'],
    ['unsafe destructured', 'const { unsafe } = client;'],
    ['execute with a template literal', 'db.execute(`select * from t where id = ${id}`);'],
    ['execute with a template without values', 'db.execute(`select 1`);'],
    ['execute with a concatenation', "db.execute('select ' + column);"],
    ['execute with a variable', 'db.execute(text);'],
    ['execute with a member', 'db.execute(input.query);'],
    ['execute with a call result', 'db.execute(build());'],
    ['execute through a computed key', "db['execute'](`select ${id}`);"],
    ['execute with a cast', 'db.execute(text as never);'],
  ])('refuses %s', (_, code) => {
    expect(errors(code)).toContain(MESSAGE);
  });

  it('finds no raw SQL in the package source, nor in the guide samples the site lint skips', () => {
    const folders = [
      new URL('../src/', import.meta.url),
      new URL('../../../site/snippets/build/drizzle/', import.meta.url),
    ];

    for (const dir of folders)
      for (const name of readdirSync(dir).filter((n) => n.endsWith('.ts'))) {
        const text = readFileSync(new URL(name, dir), 'utf8');

        expect(linter.verify(text, config, name), name).toEqual([]);
      }
  });
});
