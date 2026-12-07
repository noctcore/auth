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
 * the way PostgreSQL's lexer splits it (`readSql`: comments, strings, quoted
 * names and dollar-quoted bodies, which are read as SQL too), then each
 * statement lowercased, with a `public.` prefix taken off. A file with a
 * comment, string or body that never closes is refused, since the rest of it
 * cannot be read. It is a guard against the usual mistakes, not a SQL
 * parser: a statement built at run time (`EXECUTE 'DROP ...'`), or a table
 * reached through another schema name, is not seen.
 */
import { getTableConfig, type PgTable } from 'drizzle-orm/pg-core';
import { readSql } from './sql-text';
import { authCounters, authSessionEpochs, authSessions, authTokens } from './tables';

/** A table the check protects: its name, the columns it must keep, and its keys. */
export interface ProtectedTable {
  readonly name: string;
  readonly columns: readonly string[];
  /** Columns whose NOT NULL a store relies on. */
  readonly notNull?: readonly string[];
  /**
   * Names of the keys (primary and unique constraints, unique indexes) that
   * must not be dropped, by `DROP CONSTRAINT` or `DROP INDEX`.
   */
  readonly constraints?: readonly string[];
}

export interface MigrationProblem {
  /** The statement, as the check read it (lowercased, without quotes). */
  readonly statement: string;
  readonly reason: string;
}

export interface CheckMigrationOptions {
  /**
   * Your user table and the columns the user store maps, by their SQL names,
   * in the order id, email, email verified, password hash, soft-delete mark.
   * Leave out to check only the library's tables.
   *
   * The id and the email keep their NOT NULL, and the keys that make them
   * unique may not be dropped: the table's primary key (`<table>_pkey`) and
   * the email's unique key under PostgreSQL's and drizzle-kit's default
   * names (`<table>_<email>_key`, `<table>_<email>_unique`). Name a key
   * called otherwise in `constraints`: sign-up's race against itself is
   * decided by that unique index.
   */
  readonly userTable?: {
    readonly name: string;
    readonly columns: readonly string[];
    readonly constraints?: readonly string[];
  };
}

function describe(table: PgTable): ProtectedTable {
  const config = getTableConfig(table);

  const constraints = [
    ...config.primaryKeys.map((key) => key.getName()),
    ...config.uniqueConstraints.flatMap((key) => key.getName() ?? []),
    ...config.indexes.flatMap((index) => (index.config.unique ? [index.config.name] : [])),
    ...config.columns.filter((column) => column.primary).map(() => `${config.name}_pkey`),
  ].filter((name): name is string => typeof name === 'string');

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

/** One statement normalised for matching: lowercased, spaces collapsed, no `public.` prefix. */
function normalise(statement: string): string {
  return statement
    .replace(/\bpublic\./gu, '')
    .replace(/\s+/gu, ' ')
    .trim()
    .toLowerCase();
}

/** The statements of a migration file, normalised; see `readSql` for how it is split. */
export function migrationStatements(text: string): {
  statements: string[];
  bodyStatements: string[];
  unclosed?: string;
  tooDeep?: true;
} {
  const read = readSql(text);
  const keep = (list: readonly string[]) => list.map(normalise).filter((s) => s !== '');

  return {
    statements: keep(read.statements),
    bodyStatements: keep(read.bodyStatements),
    ...(read.unclosed === undefined ? {} : { unclosed: read.unclosed }),
    ...(read.tooDeep ? { tooDeep: true as const } : {}),
  };
}

const NAME = '([a-z_][a-z0-9_$]*)';
const IF_EXISTS = '(?:if exists )?';

// Built once: every statement and action is matched against the same patterns.
const DROP_TABLE = new RegExp(`^drop table ${IF_EXISTS}`, 'u');
const ALTER_TABLE = new RegExp(`^alter table ${IF_EXISTS}(?:only )?${NAME} (.+)$`, 'u');
const DROP_COLUMN = new RegExp(`^drop (?:column )?${IF_EXISTS}${NAME}`, 'u');
const RENAME_COLUMN = new RegExp(`^rename (?:column )?${NAME} to `, 'u');
const RETYPE_COLUMN = new RegExp(`^alter (?:column )?${NAME} (?:set data )?type `, 'u');
const DROP_NOT_NULL = new RegExp(`^alter (?:column )?${NAME} drop not null`, 'u');
const DROP_CONSTRAINT = new RegExp(`^drop constraint ${IF_EXISTS}${NAME}`, 'u');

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
  const keys = new Map(tables.flatMap((t) => (t.constraints ?? []).map((k) => [k, t.name])));
  const reasons: string[] = [];

  const droppedIndex = /^drop index (?:concurrently )?(?:if exists )?/u.exec(statement);

  if (droppedIndex)
    for (const name of tableNames(statement.slice(droppedIndex[0].length), [
      ' cascade',
      ' restrict',
    ])) {
      const owner = keys.get(name);

      if (owner) reasons.push(`drops the key ${name} of ${owner}`);
    }

  const dropped = DROP_TABLE.exec(statement);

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

  const altered = ALTER_TABLE.exec(statement);

  const table = altered ? byName.get(altered[1] ?? '') : undefined;

  if (!altered || !table) return reasons;

  const body = altered[2] ?? '';
  const needed = new Set(table.columns);
  const notNull = new Set(table.notNull ?? []);
  const constraints = new Set(table.constraints ?? []);

  if (/^rename to /u.test(body)) reasons.push(`renames the table ${table.name}`);

  if (/^set schema /u.test(body)) reasons.push(`moves the table ${table.name} to another schema`);

  for (const action of actionsOf(body)) {
    const column = DROP_COLUMN.exec(action) ?? RENAME_COLUMN.exec(action);

    if (column && needed.has(column[1] ?? '') && !/^drop constraint /u.test(action))
      reasons.push(
        `${action.startsWith('drop') ? 'drops' : 'renames'} the column ${table.name}.${column[1]}`,
      );

    const typed = RETYPE_COLUMN.exec(action);

    if (typed && needed.has(typed[1] ?? ''))
      reasons.push(`changes the type of ${table.name}.${typed[1]}`);

    const nullable = DROP_NOT_NULL.exec(action);

    if (nullable && notNull.has(nullable[1] ?? ''))
      reasons.push(`drops NOT NULL from ${table.name}.${nullable[1]}`);

    const constraint = DROP_CONSTRAINT.exec(action);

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
    ...(options.userTable ? [userTableOf(options.userTable)] : []),
  ];

  const read = migrationStatements(text);

  const problems = [
    ...read.statements.flatMap((statement) =>
      problemsIn(statement, tables).map((reason) => ({ statement, reason })),
    ),
    // Inside a body a statement may follow BEGIN, THEN or a label, so it is
    // checked from every verb that could start one.
    ...read.bodyStatements.flatMap((statement) =>
      fromEachVerb(statement).flatMap((part) =>
        problemsIn(part, tables).map((reason) => ({ statement, reason })),
      ),
    ),
  ];

  if (read.tooDeep)
    problems.push({
      statement: '(the rest of the file)',
      reason: 'nests dollar-quoted bodies more than 3 deep, so the rest cannot be checked',
    });

  if (read.unclosed)
    problems.push({
      statement: '(the rest of the file)',
      reason: `has ${read.unclosed} that never closes, so the rest cannot be checked (PostgreSQL refuses it too)`,
    });

  return problems;
}

const VERBS = ['drop ', 'alter ', 'truncate '];

/** The statement from each word that starts a verb the check reads. */
function fromEachVerb(statement: string): string[] {
  const parts: string[] = [];

  for (const verb of VERBS)
    for (let at = statement.indexOf(verb); at !== -1; at = statement.indexOf(verb, at + 1))
      if (at === 0 || statement[at - 1] === ' ') parts.push(statement.slice(at));

  return parts;
}

/** The protected entry for the app's user table (see `CheckMigrationOptions.userTable`). */
function userTableOf(userTable: NonNullable<CheckMigrationOptions['userTable']>): ProtectedTable {
  const name = userTable.name.toLowerCase();
  const columns = userTable.columns.map((c) => c.toLowerCase());
  const email = columns[1];

  return {
    name,
    columns,
    notNull: columns.slice(0, 2),
    constraints: [
      `${name}_pkey`,
      ...(email ? [`${name}_${email}_key`, `${name}_${email}_unique`] : []),
      ...(userTable.constraints ?? []).map((c) => c.toLowerCase()),
    ],
  };
}
