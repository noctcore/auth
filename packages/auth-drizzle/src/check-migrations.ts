/**
 * Refuses a migration that would take away something the stores need: a
 * dropped or renamed table or column, a column whose type changes, a NOT
 * NULL the stores rely on, or a dropped key (the token table's one-token-per-
 * user key, its unique hash, a primary key). Migrations of the library's
 * tables are additive: a new release only adds tables, columns and indexes,
 * and each addition has a `.down.sql` that removes it again.
 *
 * Run it over your migrations folder in CI (`auth-drizzle-check-migrations
 * drizzle/`) or call `checkMigrationSql` yourself. It reads the SQL text
 * drizzle-kit writes (one statement per `--> statement-breakpoint`, or
 * statements ended by `;`), lowercased, with quotes and a `public.` prefix
 * taken off. It is a guard against the usual mistakes, not a SQL parser: a
 * statement built at run time, or a table reached through another schema
 * name, is not seen.
 */
import { getTableConfig, type PgTable } from 'drizzle-orm/pg-core';
import { authCounters, authSessionEpochs, authSessions, authTokens } from './tables';

/** A table the check protects: its name, the columns it must keep, and its keys. */
export interface ProtectedTable {
  readonly name: string;
  readonly columns: readonly string[];
  /** Columns whose NOT NULL a store relies on. */
  readonly notNull?: readonly string[];
  /** Constraint names (primary and unique keys) that must not be dropped. */
  readonly constraints?: readonly string[];
}

export interface MigrationProblem {
  /** The statement, as the check read it (lowercased, without quotes). */
  readonly statement: string;
  readonly reason: string;
}

export interface CheckMigrationOptions {
  /**
   * Your user table and the columns the user store maps, by their SQL names.
   * Leave out to check only the library's tables.
   */
  readonly userTable?: { readonly name: string; readonly columns: readonly string[] };
}

function describe(table: PgTable): ProtectedTable {
  const config = getTableConfig(table);

  const constraints = [
    ...config.primaryKeys.map((key) => key.getName()),
    ...config.uniqueConstraints.flatMap((key) => key.getName() ?? []),
    ...config.columns.filter((column) => column.primary).map(() => `${config.name}_pkey`),
  ];

  return {
    name: config.name,
    columns: config.columns.map((column) => column.name),
    notNull: config.columns.filter((column) => column.notNull).map((column) => column.name),
    constraints,
  };
}

/** The library's own tables, read from their Drizzle definitions. */
export const LIBRARY_TABLES: readonly ProtectedTable[] = [
  authTokens,
  authSessions,
  authSessionEpochs,
  authCounters,
].map(describe);

/**
 * The text with each closed block comment replaced by a space, in one linear
 * pass. An unclosed opener alone is dropped and everything after it is kept,
 * so nothing it hides escapes the check (PostgreSQL refuses such a file
 * anyway). A lazy regex here is quadratic on a file of many unclosed openers.
 */
function withoutBlockComments(text: string): string {
  let out = '';
  let at = 0;

  for (;;) {
    const open = text.indexOf('/*', at);

    if (open === -1) return out + text.slice(at);

    const close = text.indexOf('*/', open + 2);

    out += `${text.slice(at, open)} `;

    if (close === -1) return out + text.slice(open + 2);

    at = close + 2;
  }
}

/** The line up to its `--` comment. */
function withoutLineComment(line: string): string {
  const at = line.indexOf('--');

  return at === -1 ? line : line.slice(0, at);
}

/** The statements of a migration file, comments removed, normalised for matching. */
export function migrationStatements(text: string): string[] {
  return withoutBlockComments(text)
    .split('\n')
    .map((line) => (line.trimStart().startsWith('-->') ? ';' : withoutLineComment(line)))
    .join('\n')
    .split(';')
    .map((statement) =>
      statement
        .replace(/"/gu, '')
        .replace(/\bpublic\./gu, '')
        .replace(/\s+/gu, ' ')
        .trim()
        .toLowerCase(),
    )
    .filter((statement) => statement !== '');
}

const NAME = '([a-z_][a-z0-9_$]*)';
const IF_EXISTS = '(?:if exists )?';

/**
 * The table names of a DROP TABLE or TRUNCATE after its keywords, with the
 * trailing options taken off one by one (string checks, no backtracking).
 */
function tableNames(rest: string, options: readonly string[]): string[] {
  let names = rest;

  for (let cut = true; cut;) {
    cut = false;

    for (const option of options)
      if (names.endsWith(option)) {
        names = names.slice(0, -option.length);
        cut = true;
      }
  }

  return names.split(',').map((name) => name.trim());
}

/** The actions of an ALTER TABLE, split on the commas outside parentheses. */
function actionsOf(body: string): string[] {
  const actions: string[] = [];
  let depth = 0;
  let start = 0;

  for (let i = 0; i < body.length; i++) {
    const char = body[i];

    if (char === '(') depth++;
    else if (char === ')') depth = Math.max(0, depth - 1);
    else if (char === ',' && depth === 0) {
      actions.push(body.slice(start, i));
      start = i + 1;
    }
  }

  actions.push(body.slice(start));

  return actions.map((action) => action.trim());
}

/** Every problem in one statement, against the protected tables. */
function problemsIn(statement: string, tables: readonly ProtectedTable[]): string[] {
  const byName = new Map(tables.map((table) => [table.name, table]));
  const reasons: string[] = [];

  const dropped = new RegExp(`^drop table ${IF_EXISTS}`, 'u').exec(statement);

  if (dropped)
    for (const name of tableNames(statement.slice(dropped[0].length), [' cascade', ' restrict']))
      if (byName.has(name)) reasons.push(`drops the table ${name}`);

  const truncated = /^truncate (?:table )?(?:only )?/u.exec(statement);

  if (truncated)
    for (const name of tableNames(statement.slice(truncated[0].length), [
      ' restart identity',
      ' continue identity',
      ' cascade',
      ' restrict',
    ]))
      if (byName.has(name)) reasons.push(`empties the table ${name}`);

  const altered = new RegExp(`^alter table ${IF_EXISTS}(?:only )?${NAME} (.+)$`, 'u').exec(
    statement,
  );

  const table = altered ? byName.get(altered[1] ?? '') : undefined;

  if (!altered || !table) return reasons;

  const body = altered[2] ?? '';
  const needed = new Set(table.columns);
  const notNull = new Set(table.notNull ?? []);
  const constraints = new Set(table.constraints ?? []);

  if (/^rename to /u.test(body)) reasons.push(`renames the table ${table.name}`);

  if (/^set schema /u.test(body)) reasons.push(`moves the table ${table.name} to another schema`);

  for (const action of actionsOf(body)) {
    const column =
      new RegExp(`^drop (?:column )?${IF_EXISTS}${NAME}`, 'u').exec(action) ??
      new RegExp(`^rename (?:column )?${NAME} to `, 'u').exec(action);

    if (column && needed.has(column[1] ?? '') && !/^drop constraint /u.test(action))
      reasons.push(
        `${action.startsWith('drop') ? 'drops' : 'renames'} the column ${table.name}.${column[1]}`,
      );

    const typed = new RegExp(`^alter (?:column )?${NAME} (?:set data )?type `, 'u').exec(action);

    if (typed && needed.has(typed[1] ?? ''))
      reasons.push(`changes the type of ${table.name}.${typed[1]}`);

    const nullable = new RegExp(`^alter (?:column )?${NAME} drop not null`, 'u').exec(action);

    if (nullable && notNull.has(nullable[1] ?? ''))
      reasons.push(`drops NOT NULL from ${table.name}.${nullable[1]}`);

    const constraint = new RegExp(`^drop constraint ${IF_EXISTS}${NAME}`, 'u').exec(action);

    if (constraint && constraints.has(constraint[1] ?? ''))
      reasons.push(`drops the key ${constraint[1]} of ${table.name}`);
  }

  return reasons;
}

/** The problems in one migration's SQL text: an empty list when it is safe to apply. */
export function checkMigrationSql(
  text: string,
  options: CheckMigrationOptions = {},
): MigrationProblem[] {
  const tables = [
    ...LIBRARY_TABLES,
    ...(options.userTable
      ? [
          {
            name: options.userTable.name.toLowerCase(),
            columns: options.userTable.columns.map((c) => c.toLowerCase()),
          },
        ]
      : []),
  ];

  return migrationStatements(text).flatMap((statement) =>
    problemsIn(statement, tables).map((reason) => ({ statement, reason })),
  );
}
