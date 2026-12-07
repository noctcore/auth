/**
 * Refuses a migration that could take away something the stores need. It is
 * an allowlist: a statement that touches a protected table is refused unless
 * it is one of a few additive forms.
 *
 * A statement touches a protected table when it names, anywhere in it, one
 * of the library's tables, one of their keys or indexes, or (with
 * `userTable`) your user table, its keys or its id sequence. Names are
 * matched as whole words, without regard to case or schema, inside `DO`
 * blocks and function bodies too. Such a statement passes only when it is:
 *
 * - `CREATE TABLE [IF NOT EXISTS]` of a protected table (no `INHERITS`, no
 *   `PARTITION OF`), or of another table that names a protected one only in
 *   `REFERENCES` (a foreign key);
 * - `CREATE [UNIQUE] INDEX`;
 * - `ALTER TABLE` of a protected table whose every action is an `ADD`: a
 *   column (on a library table, nullable or with a default, and not a key or
 *   check) or a constraint (on a library table, only a foreign key); or
 *   `ALTER TABLE` of another table that names a protected one only in
 *   `REFERENCES`;
 * - `UPDATE`, `DELETE`, `MERGE` or a plain `INSERT` (no `ON CONFLICT DO
 *   UPDATE`) whose target is another table, or a plain `INSERT` into your
 *   user table; never one into a library table;
 * - a view, a policy, a function or procedure of another table (the body is
 *   checked statement by statement), `COMMENT ON`, `GRANT`, a `SELECT`, or a
 *   PL/pgSQL expression (`IF`, `WHEN`, `CASE`, `RAISE`, `PERFORM`, `RETURN`
 *   without `QUERY`, an assignment).
 *
 * Everything else that names a protected table is refused: `DROP`,
 * `TRUNCATE`, `RENAME`, `ALTER COLUMN`, `UPDATE` or `DELETE` of it, `MERGE`
 * into it, `COPY`, a rule, a trigger, `REVOKE`, row level security, a key or
 * index renamed or dropped, and forms this list does not know. Some
 * statements are refused without naming one, since they can take a
 * protected table, column or default with them: `DROP SCHEMA`, `DROP
 * EXTENSION`, `DROP TYPE` and the like with `CASCADE`, `DROP OWNED`, and
 * `ALTER SCHEMA ... RENAME`. So is a `DO` block or function whose body is a
 * single-quoted string (the check cannot read SQL inside a string), a
 * `U&"..."` name (not decoded), and a file with a comment, string or body
 * that never closes.
 *
 * Run it over your migrations folder in CI (`auth-drizzle-check-migrations
 * drizzle/`) or call `checkMigrationSql` yourself; see `readSql` for how the
 * text is split. It is a guard against the usual mistakes, not a SQL parser:
 * SQL built at run time (`EXECUTE`), a function defined elsewhere and called
 * here, and changes around the tables that name none of them (privileges
 * granted or revoked in bulk, the `search_path`) are not seen. A reviewed
 * file it refuses can be left out with the command's `--allow`.
 */
import { getTableConfig, type PgTable } from 'drizzle-orm/pg-core';
import { QUOTED_SEPARATOR, readSql } from './sql-text';
import { authCounters, authSessionEpochs, authSessions, authTokens } from './tables';

/** A table the check protects: its name, its columns, and the names that reach it. */
export interface ProtectedTable {
  readonly name: string;
  readonly columns: readonly string[];
  /** Columns whose NOT NULL a store relies on. */
  readonly notNull?: readonly string[];
  /**
   * Names of the keys (primary and unique constraints, unique indexes): a
   * statement that names one is checked like one that names the table.
   */
  readonly constraints?: readonly string[];
  /** Names of its other indexes and objects (a sequence), checked the same way. */
  readonly otherNames?: readonly string[];
}

export interface MigrationProblem {
  /** The statement, as the check read it (comments out, strings emptied, unquoted words lowercased). */
  readonly statement: string;
  readonly reason: string;
}

export interface CheckMigrationOptions {
  /**
   * Your user table and the columns the user store maps, by their SQL names,
   * in the order id, email, email verified, password hash, soft-delete mark.
   * Leave out to check only the library's tables. A schema prefix is taken
   * off the name.
   *
   * A statement naming the table, its primary key (`<table>_pkey`), the
   * email's unique key under PostgreSQL's and drizzle-kit's default names
   * (`<table>_<email>_key`, `<table>_<email>_unique`), the id's default
   * sequence (`<table>_<id>_seq`) or a key named in `constraints` is checked
   * like one naming a library table. Name your email's unique index in
   * `constraints` when it is called otherwise: sign-up's race against itself
   * is decided by it.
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
    otherNames: config.indexes.flatMap((index) =>
      index.config.unique || index.config.name === undefined ? [] : [index.config.name],
    ),
  };
}

/** The library's own tables, read from their Drizzle definitions. */
export const LIBRARY_TABLES: readonly ProtectedTable[] = [
  authTokens,
  authSessions,
  authSessionEpochs,
  authCounters,
].map(describe);

/** One statement for matching: spaces collapsed, none around a dot. */
function normalise(statement: string): string {
  return statement
    .replace(/\s+/gu, ' ')
    .replace(/ ?\. ?/gu, '.')
    .trim();
}

/** The statements of a migration file, normalised; see `readSql` for how it is split. */
export function migrationStatements(text: string): {
  statements: string[];
  bodyStatements: string[];
  unclosed?: string;
  tooDeep?: true;
  unicodeName?: true;
} {
  const read = readSql(text);
  const keep = (list: readonly string[]) => list.map(normalise).filter((s) => s !== '');

  return {
    statements: keep(read.statements),
    bodyStatements: keep(read.bodyStatements),
    ...(read.unclosed === undefined ? {} : { unclosed: read.unclosed }),
    ...(read.tooDeep ? { tooDeep: true as const } : {}),
    ...(read.unicodeName ? { unicodeName: true as const } : {}),
  };
}

/** One word of a name: a quoted name is one word too (see `readSql`). */
const WORD = '[^\\s.,()*;=]+';
/** A name, schema-qualified or not; its last word is the name. */
const QUALIFIED = `(${WORD}(?:\\.${WORD})*)`;
/** `[ONLY] name`, `ONLY (name)` or `name *`, before the rest of the statement. */
const RELATION = `(?:only ?\\(? ?|\\( ?)?${QUALIFIED}(?: ?\\))?(?: ?\\*)?`;

const CREATE_TABLE = new RegExp(
  `^create (?:(?:global |local )?(?:temp|temporary) |unlogged )?table (?:if not exists )?${QUALIFIED}`,
  'u',
);

const ALTER_TABLE = new RegExp(`^alter table (?:if exists )?${RELATION} ?(.*)$`, 'u');
const WRITE = new RegExp(`^(update|delete from|merge into|insert into) ${RELATION}`, 'u');

const VIEW = new RegExp(
  `^create (?:or replace )?(?:(?:temp|temporary) )?(?:recursive )?(?:materialized )?view (?:if not exists )?${QUALIFIED}`,
  'u',
);

const POLICY = new RegExp(`^(?:create|alter) policy ${WORD} on ${QUALIFIED}`, 'u');
const REFERENCES = new RegExp(`(?<![\\w$])references ${QUALIFIED}`, 'gu');

/** Statements that only read, add an index or object of their own, or say who may read. */
const ALWAYS = [
  /^select /u,
  /^create (?:unique )?index /u,
  /^create (?:or replace )?(?:function|procedure) /u,
  /^comment on /u,
  /^grant /u,
  // PL/pgSQL expressions: none can hold a write.
  /^(?:if|elsif|while|when|case|raise|perform) /u,
  /^return (?!query )/u,
  /^[^\s:]+ ?:= /u,
];

const ADD_COLUMN =
  /^add (?:column )?(?:if not exists )?(?!constraint )(?!(?:primary|unique|check|foreign|exclude) )\S/u;

const ADD_CONSTRAINT = /^add (?:constraint \S+ )?(primary key|unique|check|foreign key|exclude)/u;
const KEY_OR_CHECK = /(?<![\w$])(?:primary key|unique|check|exclude)(?![\w$])/u;

/** A `DO` block has one body: when it is not dollar-quoted, it is a string. */
const DO_BLOCK = /^do (?:\$\$|[a-z&]*''|language )/u;
const FUNCTION_STRING_BODY = /^create (?:or replace )?(?:function|procedure) .*\bas [a-z&]*''/u;

const DROP_CASCADE =
  /^drop (?:schema|extension|type|domain|function|procedure|routine|aggregate|operator|collation|sequence) /u;

/** Where a body statement may hold another: after BEGIN, THEN, ELSE, LOOP, EXCEPTION, DECLARE. */
const BODY_BREAK = /(?<![\w$])(?:begin|then|else|loop|exception|declare|atomic)(?![\w$])/u;
/** At the top only a SQL-standard body (`BEGIN ATOMIC`) holds statements. */
const TOP_BREAK = /(?<![\w$])atomic(?![\w$])/u;

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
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

/** The last word of a qualified name, lowercased. */
function lastWord(qualified: string | undefined): string {
  return (qualified ?? '').split('.').pop()?.toLowerCase() ?? '';
}

/** The names the check protects, and how it tells them apart. */
class Protected {
  private readonly mention: RegExp;
  private readonly tables: Set<string>;
  private readonly library: Set<string>;

  constructor(tables: readonly ProtectedTable[]) {
    this.tables = new Set(tables.map((t) => t.name.toLowerCase()));
    this.library = new Set(LIBRARY_TABLES.map((t) => t.name));

    const names = tables.flatMap((t) => [
      t.name,
      ...(t.constraints ?? []),
      ...(t.otherNames ?? []),
    ]);

    this.mention = new RegExp(
      `(?<![\\w$])(?:${names.map(escapeRegExp).join('|')})(?![\\w$])`,
      'iu',
    );
  }

  /** The first protected name in `text`, or null. */
  named(text: string): string | null {
    return this.mention.exec(text)?.[0].toLowerCase() ?? null;
  }

  isTable(qualified: string | undefined): boolean {
    return this.tables.has(lastWord(qualified));
  }

  isLibrary(qualified: string | undefined): boolean {
    return this.library.has(lastWord(qualified));
  }

  /** True when `segment` names a protected table only in `REFERENCES` (a foreign key). */
  onlyReferenced(segment: string): boolean {
    return this.named(segment.replace(REFERENCES, 'references _')) === null;
  }

  /** True when every action adds something, as `ALTER TABLE` of a protected table may. */
  addsOnly(qualified: string | undefined, body: string): boolean {
    const library = this.isLibrary(qualified);

    return (
      body !== '' &&
      actionsOf(body).every((action) => {
        if (ADD_COLUMN.test(action))
          return (
            !library ||
            (!KEY_OR_CHECK.test(action) &&
              (!/(?<![\w$])not null(?![\w$])/u.test(action) ||
                /(?<![\w$])default(?![\w$])/u.test(action)))
          );

        const constraint = ADD_CONSTRAINT.exec(action);

        return constraint !== null && (!library || constraint[1] === 'foreign key');
      })
    );
  }

  /** True when `segment`, which names a protected table, is one of the allowed forms. */
  allows(segment: string): boolean {
    if (ALWAYS.some((form) => form.test(segment))) return true;

    const created = CREATE_TABLE.exec(segment);

    if (created)
      return this.isTable(created[1])
        ? !/ inherits | partition of /u.test(` ${segment} `)
        : this.onlyReferenced(segment);

    const altered = ALTER_TABLE.exec(segment);

    if (altered)
      return this.isTable(altered[1])
        ? this.addsOnly(altered[1], altered[2] ?? '')
        : this.onlyReferenced(segment);

    const written = WRITE.exec(segment);

    if (written) {
      if (!this.isTable(written[2])) return true;

      // A seed row in the user table; never a library table, never an upsert.
      return (
        written[1] === 'insert into' &&
        !this.isLibrary(written[2]) &&
        !/(?<![\w$])do update(?![\w$])/u.test(segment)
      );
    }

    const view = VIEW.exec(segment) ?? POLICY.exec(segment);

    return view !== null && !this.isTable(view[1]);
  }
}

/** The reasons a statement is refused whether or not it names a protected table. */
function refusedAnyway(segment: string): string[] {
  const reasons: string[] = [];

  if (DROP_CASCADE.test(segment) && segment.endsWith(' cascade'))
    reasons.push('drops with CASCADE, which can take a protected table, column or default with it');

  if (segment.startsWith('drop owned '))
    reasons.push('drops everything a role owns, the protected tables included');

  if (/^alter schema \S+ rename to /u.test(segment))
    reasons.push('renames a schema, which moves the protected tables out of reach');

  if (DO_BLOCK.test(segment) && !segment.includes('$$'))
    reasons.push('runs a DO block whose body is a string, which the check cannot read');

  if (FUNCTION_STRING_BODY.test(segment))
    reasons.push('defines a function whose body is a string, which the check cannot read');

  return reasons;
}

/** The problems in one migration's SQL text: an empty list when it is safe to apply. */
export function checkMigrationSql(
  text: string,
  options: CheckMigrationOptions = {},
): MigrationProblem[] {
  const guard = new Protected([
    ...LIBRARY_TABLES,
    ...(options.userTable ? [userTableOf(options.userTable)] : []),
  ]);

  const read = migrationStatements(text);

  const check = (statement: string, breaks: RegExp): MigrationProblem[] => {
    const reasons = new Set<string>();

    for (const part of statement.split(breaks)) {
      const segment = part.trim();

      for (const reason of refusedAnyway(segment)) reasons.add(reason);

      const name = guard.named(segment);

      if (name !== null && !guard.allows(segment))
        reasons.add(`touches ${name} and is not one of the additive forms the check allows`);
    }

    const shown = statement.replaceAll(QUOTED_SEPARATOR, ' ');

    return [...reasons].map((reason) => ({ statement: shown, reason }));
  };

  const problems = [
    ...read.statements.flatMap((statement) => check(statement, TOP_BREAK)),
    ...read.bodyStatements.flatMap((statement) => check(statement, BODY_BREAK)),
  ];

  const rest = (reason: string) => problems.push({ statement: '(the rest of the file)', reason });

  if (read.unicodeName)
    rest('has a U& quoted name, which the check does not decode, so the rest cannot be checked');

  if (read.tooDeep) rest('nests code bodies more than 3 deep, so the rest cannot be checked');

  if (read.unclosed) rest(`has ${read.unclosed} that never closes, so the rest cannot be checked`);

  return problems;
}

/** The protected entry for the app's user table (see `CheckMigrationOptions.userTable`). */
function userTableOf(userTable: NonNullable<CheckMigrationOptions['userTable']>): ProtectedTable {
  // Names are matched without their schema, so the table's is taken off.
  const name = userTable.name.toLowerCase().replace(/^.*\./u, '');
  const columns = userTable.columns.map((c) => c.toLowerCase());
  const [id, email] = columns;

  return {
    name,
    columns,
    notNull: columns.slice(0, 2),
    constraints: [
      `${name}_pkey`,
      ...(email ? [`${name}_${email}_key`, `${name}_${email}_unique`] : []),
      ...(userTable.constraints ?? []).map((c) => c.toLowerCase()),
    ],
    otherNames: id ? [`${name}_${id}_seq`] : [],
  };
}
