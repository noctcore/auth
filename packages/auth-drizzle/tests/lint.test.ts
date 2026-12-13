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
  "Bind values with the sql template (or sql.identifier for a name); sql.raw, unsafe, execute and the client's query take only a sql template or a string literal, and a fragment is never built by hand.";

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
    ['a type import of SQL', "import type { SQL } from 'drizzle-orm';"],
    ['an aliased type import of SQL', "import { type SQL as Fragment } from 'drizzle-orm';"],
    ['SQL imported under its own name', "import { SQL, sql } from 'drizzle-orm';"],
    ['the client query with a literal', "await db.$client.query('select 1');"],
    ['reflection on another key', "Reflect.get(sql, 'identifier');"],
    ['an unrelated query call', 'await pool.query(text);'],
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
    ['a fragment built with new SQL', 'new SQL([new StringChunk(text)]);'],
    ['a fragment built through a namespace', 'new orm.SQL([chunk]);'],
    ['a string chunk built by hand', 'new StringChunk(text);'],
    ['StringChunk imported', "import { StringChunk } from 'drizzle-orm';"],
    ['StringChunk imported from a subpath', "import { StringChunk } from 'drizzle-orm/sql';"],
    ['SQL imported under another name', "import { SQL as Fragment } from 'drizzle-orm';"],
    ['raw read through Reflect.get', "Reflect.get(sql, 'raw')(text);"],
    ['unsafe read through Reflect.get with a template key', 'Reflect.get(client, `unsafe`);'],
    ['raw read through a property descriptor', "Object.getOwnPropertyDescriptor(sql, 'raw');"],
    [
      'unsafe read through Reflect.getOwnPropertyDescriptor',
      "Reflect.getOwnPropertyDescriptor(client, 'unsafe');",
    ],
    ['the client query with a variable', 'await db.$client.query(text, params);'],
    ['the client query with a template', 'await db.$client.query(`select ${id}`);'],
    ['the client query with a config object', 'await db.$client.query({ text, values });'],
    ['the client query through computed keys', "await db['$client']['query'](text);"],
  ])('refuses %s', (_, code) => {
    expect(errors(code)).toContain(MESSAGE);
  });

  // ESLint over the package source and the guide samples takes longer than 5s on Windows CI.
  it(
    'finds no raw SQL in the package source, nor in the guide samples the site lint skips',
    { timeout: 30_000 },
    () => {
      const folders = [
        new URL('../src/', import.meta.url),
        new URL('../../../site/snippets/build/drizzle/', import.meta.url),
      ];

      for (const dir of folders)
        for (const name of readdirSync(dir).filter((n) => n.endsWith('.ts'))) {
          const text = readFileSync(new URL(name, dir), 'utf8');

          expect(linter.verify(text, config, name), name).toEqual([]);
        }
    },
  );
});
