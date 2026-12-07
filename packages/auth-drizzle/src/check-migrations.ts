/**
 * Refuses a migration that would take away something the stores need: a
 * dropped or renamed table or column, a column whose type changes, a NOT
 * NULL the stores rely on, or a dropped key (the token table's one-token-per-
 * user key, its unique hash, a primary key). Migrations of the library's
 * tables are additive: a new release only adds tables, columns and indexes,
 * and each addition has a `.down.sql` that removes it again.
 *
 * It also refuses what would empty or rewrite those tables behind the
 * stores' back: a `DELETE FROM` a library table, a `CREATE RULE` on a
 * protected table, a renamed key or index of one (a rename is how a later
 * drop slips by), and `DROP SCHEMA ... CASCADE` or `DROP OWNED`, which drop
 * whatever is in the way.
 *
 * Run it over your migrations folder in CI (`auth-drizzle-check-migrations
 * drizzle/`) or call `checkMigrationSql` yourself. It splits the SQL text
 * with `readSql` (comments, strings, quoted names and dollar-quoted bodies,
 * which are read as SQL too), then reads each statement lowercased, with any
 * schema prefix taken off (so a table of the same name in another schema
 * counts as protected too). A file with a comment, string or body that never
 * closes is refused, since the rest of it cannot be read, and so is a `DO`
 * block or function whose body is a single-quoted string, since the check
 * cannot read SQL inside a string. It is a guard against the usual mistakes,
 * not a SQL parser: a statement built at run time (`EXECUTE 'DROP ...'`, or
 * from a variable), a trigger, or a function defined elsewhere and called
 * here is not seen.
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

const LIBRARY_NAMES = new Set(LIBRARY_TABLES.map((table) => table.name));

/** One statement normalised for matching: lowercased, spaces collapsed, no schema prefix. */
function normalise(statement: string): string {
  return statement.toLowerCase().replace(SCHEMA_PREFIX, '').replace(/\s+/gu, ' ').trim();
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
/** A table to alter: `[ONLY] name`, `ONLY (name)` or `name *` (with or without spaces). */
const RELATION = `(?:only (?:\\( ?)?|only\\( ?|\\( ?)?${NAME}(?: ?\\))?(?: ?\\*)?`;

// A name followed by a dot and another name; the lookbehind starts it only
// at the start of a word, so the pass stays linear.
const SCHEMA_PREFIX = /(?<![a-z0-9_$])[a-z_][a-z0-9_$]*\s*\.\s*(?=[a-z_])/gu;

// Built once: every statement and action is matched against the same patterns.
const DROP_TABLE = new RegExp(`^drop table ${IF_EXISTS}`, 'u');
const ALTER_TABLE = new RegExp(`^alter table ${IF_EXISTS}${RELATION} ?(.+)$`, 'u');
/** `ALTER INDEX ... RENAME TO` renames a key's index (and the key), and a table too. */
const ALTER_RENAME = new RegExp(`^alter index ${IF_EXISTS}${NAME} rename to `, 'u');
const RENAME_CONSTRAINT = new RegExp(`^rename constraint ${NAME} to `, 'u');
const DELETE_FROM = new RegExp(`^delete from ${RELATION}(?: |$)`, 'u');

const CREATE_RULE = new RegExp(
  `^create (?:or replace )?rule ${NAME} as on [a-z]+ to ${RELATION}(?: |$)`,
  'u',
);

/** A DO block has one body: when it is not dollar-quoted, it is a string. */
const DO_STRING_BODY = /^do (?!.*\$\$)/u;
const DO_BLOCK = /^do (?:\$\$|[a-z&]*''|language )/u;
const FUNCTION_STRING_BODY = /^create (?:or replace )?(?:function|procedure) .*\bas [a-z&]*''/u;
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

  return names.split(',').map((name) =>
    name
      .trim()
      .replace(/^only ?/u, '')
      .replace(/ ?\*$/u, ''),
  );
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

  if (statement.startsWith('drop schema ') && statement.endsWith(' cascade'))
    reasons.push('drops a schema with CASCADE, which drops every table in it');

  if (/^drop owned /u.test(statement))
    reasons.push('drops everything a role owns, the protected tables included');

  if (DO_STRING_BODY.test(statement))
    reasons.push('runs a DO block whose body is a string, which the check cannot read');

  if (FUNCTION_STRING_BODY.test(statement))
    reasons.push('defines a function whose body is a string, which the check cannot read');

  const deleted = DELETE_FROM.exec(statement);

  if (deleted && LIBRARY_NAMES.has(deleted[1] ?? ''))
    reasons.push(`deletes rows of the table ${deleted[1]}`);

  const rule = CREATE_RULE.exec(statement);

  if (rule && byName.has(rule[2] ?? ''))
    reasons.push(`creates the rule ${rule[1]} on the table ${rule[2]}`);

  const renamed = ALTER_RENAME.exec(statement);

  if (renamed) {
    const name = renamed[1] ?? '';

    if (byName.has(name)) reasons.push(`renames the table ${name}`);

    const owner = keys.get(name);

    if (owner) reasons.push(`renames the key ${name} of ${owner}`);
  }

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

    const renamedKey = RENAME_CONSTRAINT.exec(action);

    if (renamedKey && constraints.has(renamedKey[1] ?? ''))
      reasons.push(`renames the key ${renamedKey[1]} of ${table.name}`);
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

  const check = (statement: string): MigrationProblem[] => {
    const parts = fromEachVerb(statement);

    // Each part is read to the end of the statement, so a statement with
    // very many of them is refused instead of read many times over.
    if (parts.length > MAX_PARTS)
      return [
        {
          statement: statement.slice(0, 200),
          reason: `holds more than ${MAX_PARTS} statements in one, too many to check; split it`,
        },
      ];

    return [...new Set(parts.flatMap((part) => problemsIn(part, tables)))].map((reason) => ({
      statement,
      reason,
    }));
  };

  const problems = [...read.statements, ...read.bodyStatements].flatMap(check);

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

const VERBS = ['drop ', 'alter ', 'truncate ', 'delete ', 'create ', 'do '];

/** Verb starts read in one statement before it is refused as too many to check. */
const MAX_PARTS = 100;

/**
 * The statement from each verb the check reads, wherever a statement could
 * start with it: inside a body after BEGIN, THEN, LOOP or a label, inside a
 * WITH after its `(`, after EXPLAIN ANALYZE, and so on. So every word is a
 * possible start.
 */
function fromEachVerb(statement: string): string[] {
  const parts: string[] = [];

  for (const verb of VERBS)
    for (let at = statement.indexOf(verb); at !== -1; at = statement.indexOf(verb, at + 1))
      if (at === 0 || statement[at - 1] === ' ' || statement[at - 1] === '(') {
        const part = statement.slice(at);

        // `ON CONFLICT DO ...` or a rule's `DO INSTEAD` is not a DO block.
        if (verb !== 'do ' || DO_BLOCK.test(part)) parts.push(part);
      }

  return parts;
}

/** The protected entry for the app's user table (see `CheckMigrationOptions.userTable`). */
function userTableOf(userTable: NonNullable<CheckMigrationOptions['userTable']>): ProtectedTable {
  // Statements are read without their schema prefix, so the name is too.
  const name = userTable.name.toLowerCase().replace(/^.*\./u, '');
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
