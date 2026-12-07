/**
 * Catches a migration that would break or empty the library's tables by
 * mistake. It is not a security boundary: whoever writes migrations can
 * already change the database at will, and a migration written on purpose to
 * do harm can get past it. Review migrations as code; this check is the
 * second pair of eyes for the usual slips.
 *
 * It is an allowlist: a statement that touches a protected table is refused
 * unless it is one of a few additive forms. A statement touches a protected
 * table when it names, anywhere in it, one of the library's tables, one of
 * their keys or indexes, or (with `userTable`) your user table, its keys or
 * its id sequence. Names are matched as whole words, without regard to case
 * or schema, inside `DO` blocks and function bodies too. Such a statement
 * passes only when it is:
 *
 * - `CREATE TABLE` of a library table exactly as the package's own migration
 *   defines it (`IF NOT EXISTS` or not), of your user table (no `INHERITS`,
 *   no `PARTITION OF`), or of another table that names a protected one only
 *   in `REFERENCES` (a foreign key);
 * - on a library table, a plain `CREATE INDEX` of its columns (not unique, no
 *   expression, no `WHERE`); on your user table any `CREATE INDEX`;
 * - `ALTER TABLE` of a library table whose every action is `ADD [COLUMN]
 *   name type [NULL] [DEFAULT constant]` with a built-in type; `ALTER TABLE`
 *   of your user table whose every action adds a column or a constraint; or
 *   `ALTER TABLE` of another table that names a protected one only in
 *   `REFERENCES`;
 * - `UPDATE`, `DELETE`, `MERGE` or a plain `INSERT` (no `ON CONFLICT DO
 *   UPDATE`) whose target is another table, or a plain `INSERT` into your
 *   user table; never one into a library table;
 * - a materialized view of your user table, or a view of it whose query
 *   joins it to another (neither can be written through); a policy of
 *   another table; a function or procedure (its body is checked statement by
 *   statement); `COMMENT ON`, `GRANT`, a `SELECT`, or a PL/pgSQL expression
 *   (`IF`, `WHEN`, `CASE`, `RAISE`, `PERFORM`, `RETURN` without `QUERY`, an
 *   assignment).
 *
 * Everything else that names a protected table is refused: `DROP`,
 * `TRUNCATE`, `RENAME`, `ALTER COLUMN`, a foreign key or other constraint
 * added to a library table, `UPDATE` or `DELETE` of it, `MERGE` into it,
 * `COPY`, any view of a library table, a view of your user table that could
 * be written through, a rule, a trigger, `REVOKE`, row level security, a key
 * or index renamed or dropped, and forms this list does not know.
 *
 * Some statements are refused whether or not they name one:
 *
 * - a foreign key to `auth_session`, `auth_token`, `auth_counter` or
 *   `auth_provider_account` without `ON DELETE CASCADE` or `ON DELETE SET
 *   NULL` (the library deletes those rows: a sign-out, a used token, the
 *   cleanup and an unlink would fail), and one to
 *   `auth_token (purpose, hash)` without `ON UPDATE CASCADE` or `SET NULL`
 *   (a new token for the same purpose replaces the hash);
 * - `DROP SCHEMA`, `DROP EXTENSION`, `DROP TYPE` and the like with
 *   `CASCADE`, `DROP OWNED` and `ALTER SCHEMA ... RENAME`, which can take a
 *   protected table, column or default with them;
 * - `ALTER ROLE`, `DATABASE` or `SYSTEM` that sets the `search_path`, which
 *   can put other tables in front of the protected ones;
 * - anything that names `standard_conforming_strings` (`SET`, `set_config`,
 *   `ALTER ... SET`): with it off, strings would end elsewhere than the check
 *   reads them;
 * - `setval` with a protected name in a string;
 * - a `DO` block or function whose body is a single-quoted string (the check
 *   cannot read SQL inside a string).
 *
 * And a file stops being read, and is refused, at a `U&"..."` name (not
 * decoded), a plain string with a backslash before a quote, and a comment,
 * string or body that never closes.
 *
 * Run it over your migrations folder in CI (`auth-drizzle-check-migrations
 * drizzle/`) or call `checkMigrationSql` yourself; see `readSql` for how the
 * text is split. It reads names, it does not parse SQL: SQL built at run time
 * (`EXECUTE`), a function defined elsewhere and called here, and changes
 * that name none of the tables (privileges granted or revoked in bulk, a
 * `public.now()` that shadows the clock) are not seen. A reviewed file it
 * refuses can be left out with the command's `--allow`.
 */
import { getTableConfig, type PgTable } from 'drizzle-orm/pg-core';
import { LIBRARY_MIGRATIONS } from './library-migration';
import { QUOTED_SEPARATOR, readSql } from './sql-text';
import {
  authCounters,
  authProviderAccountOwners,
  authProviderAccounts,
  authSessionEpochs,
  authSessions,
  authTokens,
} from './tables';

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
  authProviderAccounts,
  authProviderAccountOwners,
].map(describe);

/** The library tables whose rows the stores delete: a foreign key to one must let them go. */
const DELETED_FROM = new Set([
  'auth_session',
  'auth_token',
  'auth_counter',
  'auth_provider_account',
]);

/** One statement for matching: spaces collapsed, none around a dot. */
function normalise(statement: string): string {
  return statement
    .replace(/\s+/gu, ' ')
    .replace(/ ?\. ?/gu, '.')
    .trim();
}

interface Statement {
  readonly text: string;
  /** What its strings held (see `readSql`). */
  readonly literals: string;
}

/** The statements of a migration file, normalised; see `readSql` for how it is split. */
export function migrationStatements(text: string): {
  statements: Statement[];
  bodyStatements: Statement[];
  unclosed?: string;
  tooDeep?: true;
  unicodeName?: true;
  backslashQuote?: true;
} {
  const read = readSql(text);

  const keep = (list: readonly string[], literals: readonly string[]): Statement[] =>
    list
      .map((s, i) => ({ text: normalise(s), literals: literals[i] ?? '' }))
      .filter((s) => s.text !== '');

  return {
    statements: keep(read.statements, read.literals),
    bodyStatements: keep(read.bodyStatements, read.bodyLiterals),
    ...(read.unclosed === undefined ? {} : { unclosed: read.unclosed }),
    ...(read.tooDeep ? { tooDeep: true as const } : {}),
    ...(read.unicodeName ? { unicodeName: true as const } : {}),
    ...(read.backslashQuote ? { backslashQuote: true as const } : {}),
  };
}

/** One word of a name: a quoted name is one word too (see `readSql`). */
const WORD = '[^\\s.,()*;=]+';
/** A name, schema-qualified or not; its last word is the name. */
const QUALIFIED = `(${WORD}(?:\\.${WORD})*)`;
/** `[ONLY] name`, `ONLY (name)` or `name *`, before the rest of the statement. */
const RELATION = `(?:only ?\\(? ?|\\( ?)?${QUALIFIED}(?: ?\\))?(?: ?\\*)?`;
/** A column name: an unquoted identifier, or a quoted name (which can never be a keyword). */
const COLUMN = '(?:[a-z_][a-z0-9_$]*|"[^"\\s]+")';

const CREATE_TABLE = new RegExp(
  `^create (?:(?:global |local )?(?:temp|temporary) |unlogged )?table (?:if not exists )?${QUALIFIED}`,
  'u',
);

/** A plain `CREATE TABLE [IF NOT EXISTS] name (...)`, nothing before or after. */
const PLAIN_CREATE_TABLE = new RegExp(
  `^create table (?:if not exists )?${QUALIFIED} ?\\((.*)\\)$`,
  'u',
);

const ALTER_TABLE = new RegExp(`^alter table (?:if exists )?${RELATION} ?(.*)$`, 'u');
const WRITE = new RegExp(`^(update|delete from|merge into|insert into) ${RELATION}`, 'u');

const VIEW = new RegExp(
  `^create (?:or replace )?(?:(?:temp|temporary) )?(?:recursive )?(materialized )?view (?:if not exists )?${QUALIFIED}`,
  'u',
);

const POLICY = new RegExp(`^(?:create|alter) policy ${WORD} on ${QUALIFIED}`, 'u');

const INDEX = new RegExp(
  `^create (unique )?index (?:concurrently )?(?:if not exists )?(?:(?!on )${WORD} )?on (?:only )?${QUALIFIED} ?(.*)$`,
  'u',
);

/** What may follow the table in an index of a library table: a method and plain columns. */
const PLAIN_INDEX_COLUMNS = new RegExp(
  `^(?:using (?:btree|hash|brin|gist|gin|spgist) ?)?\\( ?${COLUMN}(?: ?, ?${COLUMN})* ?\\)$`,
  'u',
);

const REFERENCES = new RegExp(`(?<![\\w$])references (?:only )?${QUALIFIED}`, 'gu');

/** Statements that only read, add a function of their own, or say who may read. */
const ALWAYS = [
  /^select /u,
  /^create (?:or replace )?(?:function|procedure) /u,
  /^comment on /u,
  /^grant /u,
  // PL/pgSQL expressions: none can hold a write.
  /^(?:if|elsif|while|when|case|raise|perform) /u,
  /^return (?!query )/u,
  /^[^\s:]+ ?:= /u,
];

/** The built-in types a column added to a library table may have. */
const BUILTIN_TYPE =
  '(?:text|varchar|character varying|character|char|bpchar|smallint|integer|int|int2|int4|int8|bigint|boolean|bool|real|float4|float8|double precision|float|numeric|decimal|date|timestamptz|timestamp|timetz|time|interval|uuid|jsonb|json|bytea|inet|cidr|macaddr|money)' +
  '(?: ?\\( ?\\d+(?: ?, ?\\d+)? ?\\))?(?: with(?:out)? time zone)?(?: ?\\[ ?\\])*';

/** A constant: a number, a string, a boolean or NULL, cast to a built-in type or not. */
const CONSTANT = `(?:-?\\d+(?:\\.\\d+)?|e?''|true|false|null)(?: ?:: ?${BUILTIN_TYPE})?`;

/** The one action `ALTER TABLE` of a library table may have. */
const ADD_LIBRARY_COLUMN = new RegExp(
  `^add (?:column )?(?:if not exists )?${COLUMN} ${BUILTIN_TYPE}(?: null)?(?: default ${CONSTANT})?(?: null)?$`,
  'u',
);

const ADD_COLUMN =
  /^add (?:column )?(?:if not exists )?(?!constraint )(?!(?:primary|unique|check|foreign|exclude) )\S/u;

const ADD_CONSTRAINT = /^add (?:constraint \S+ )?(?:primary key|unique|check|foreign key|exclude)/u;

/** A `DO` block has one body: when it is not dollar-quoted, it is a string. */
const DO_BLOCK = /^do (?:\$\$|[a-z&]*''|language )/u;
const FUNCTION_STRING_BODY = /^create (?:or replace )?(?:function|procedure) .*\bas [a-z&]*''/u;

const DROP_CASCADE =
  /^drop (?:schema|extension|type|domain|function|procedure|routine|aggregate|operator|collation|sequence) /u;

const SEARCH_PATH =
  /^alter (?:role|user|database|system)(?: |$).*(?<![\w$])(?:set|reset) (?:"?search_path(?![\w$])|all$)/u;

const STANDARD_STRINGS = /(?<![\w$])standard_conforming_strings(?![\w$])/iu;
const SETVAL = /(?<![\w$])setval ?\(/u;

/** Where a body statement may hold another: after BEGIN, THEN, ELSE, LOOP, EXCEPTION, DECLARE. */
const BODY_BREAK = /(?<![\w$])(?:begin|then|else|loop|exception|declare|atomic)(?![\w$])/u;
/** At the top only a SQL-standard body (`BEGIN ATOMIC`) holds statements. */
const TOP_BREAK = /(?<![\w$])atomic(?![\w$])/u;

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
}

/** `text` split on the commas outside parentheses. */
function splitTopLevel(text: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;

  for (let i = 0; i < text.length; i++) {
    const char = text[i];

    if (char === '(') depth++;
    else if (char === ')') depth = Math.max(0, depth - 1);
    else if (char === ',' && depth === 0) {
      parts.push(text.slice(start, i));
      start = i + 1;
    }
  }

  parts.push(text.slice(start));

  return parts.map((part) => part.trim());
}

/** What follows `from` up to the end of its clause: a `,` or `)` outside the parentheses opened in it. */
function clauseAfter(text: string, from: number): string {
  let depth = 0;

  for (let i = from; i < text.length; i++) {
    const char = text[i];

    if (char === '(') depth++;
    else if (char === ')') {
      if (depth === 0) return text.slice(from, i);

      depth--;
    } else if (char === ',' && depth === 0) return text.slice(from, i);
  }

  return text.slice(from);
}

/** `text` with whatever is inside parentheses taken out. */
function outsideParentheses(text: string): string {
  let depth = 0;
  let out = '';

  for (const char of text) {
    if (char === '(') depth++;
    else if (char === ')') depth = Math.max(0, depth - 1);
    else if (depth === 0) out += char;
  }

  return out;
}

/** The last word of a qualified name, lowercased and out of its quotes. */
function lastWord(qualified: string | undefined): string {
  return (qualified ?? '').split('.').pop()?.replaceAll('"', '').toLowerCase() ?? '';
}

/** A table definition compared without regard to quotes, spacing or the order of its parts. */
function definitionOf(body: string): string {
  return splitTopLevel(body)
    .map((part) =>
      part
        .replaceAll('"', '')
        .replace(/ ?([(),]) ?/gu, '$1')
        .toLowerCase(),
    )
    .sort()
    .join('\n');
}

/** The library's tables as its own migrations create them. */
const LIBRARY_DEFINITIONS = new Map(
  Object.values(LIBRARY_MIGRATIONS).flatMap((text) =>
    migrationStatements(text).statements.flatMap((statement) => {
      const created = PLAIN_CREATE_TABLE.exec(statement.text);

      return created ? [[lastWord(created[1]), definitionOf(created[2] ?? '')] as const] : [];
    }),
  ),
);

/** Where the parenthesis opened at `start` closes, or -1. */
function closingParenthesis(text: string, start: number): number {
  let depth = 0;

  for (let i = start; i < text.length; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')' && --depth === 0) return i;
  }

  return -1;
}

/**
 * True when a view's query joins tables at its top level. PostgreSQL writes
 * through a view only when its query reads a single table, so such a view
 * cannot be written through.
 */
function joinsAtTop(view: string): boolean {
  let depth = 0;
  let query = '';

  // The query starts after the first AS outside parentheses (not one in the
  // column list or the options).
  for (let i = 0; i < view.length; i++) {
    if (view[i] === '(') depth++;
    else if (view[i] === ')') depth--;
    else if (depth === 0 && view.startsWith(' as ', i)) {
      query = view.slice(i + 4).trim();
      break;
    }
  }

  while (query.startsWith('(') && closingParenthesis(query, 0) === query.length - 1)
    query = query.slice(1, -1).trim();

  // A quoted name is never the keyword.
  const top = outsideParentheses(query).replace(/"[^"]*"/gu, '_');

  return /(?<![\w$])join(?![\w$])/u.test(top);
}

/** The names the check protects, and how it tells them apart. */
class Protected {
  private readonly mention: RegExp;
  private readonly libraryMention: RegExp;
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

    this.libraryMention = new RegExp(
      `(?<![\\w$])(?:${[...this.library].map(escapeRegExp).join('|')})(?![\\w$])`,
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
      splitTopLevel(body).every((action) =>
        library
          ? ADD_LIBRARY_COLUMN.test(action)
          : ADD_COLUMN.test(action) || ADD_CONSTRAINT.test(action),
      )
    );
  }

  /**
   * Null when `segment`, which names a protected table, is one of the allowed
   * forms; otherwise why it is refused.
   */
  refusal(segment: string, name: string): string | null {
    const generic = `touches ${name} and is not one of the additive forms the check allows`;

    if (ALWAYS.some((form) => form.test(segment))) return null;

    const created = CREATE_TABLE.exec(segment);

    if (created) {
      const table = lastWord(created[1]);

      if (this.isLibrary(table)) {
        const plain = PLAIN_CREATE_TABLE.exec(segment);

        return plain && definitionOf(plain[2] ?? '') === LIBRARY_DEFINITIONS.get(table)
          ? null
          : `creates ${table} otherwise than the package's migrations (migrations/*.sql) define it`;
      }

      const allowed = this.isTable(table)
        ? !/ inherits | partition of /u.test(` ${segment} `)
        : this.onlyReferenced(segment);

      return allowed ? null : generic;
    }

    const indexed = INDEX.exec(segment);

    if (indexed) {
      const plain = indexed[1] === undefined && PLAIN_INDEX_COLUMNS.test(indexed[3] ?? '');

      return !this.isLibrary(indexed[2]) || plain ? null : generic;
    }

    const altered = ALTER_TABLE.exec(segment);

    if (altered) {
      const allowed = this.isTable(altered[1])
        ? this.addsOnly(altered[1], altered[2] ?? '')
        : this.onlyReferenced(segment);

      return allowed ? null : generic;
    }

    const written = WRITE.exec(segment);

    if (written) {
      // A seed row in the user table; never a library table, never an upsert.
      const allowed =
        !this.isTable(written[2]) ||
        (written[1] === 'insert into' &&
          !this.isLibrary(written[2]) &&
          !/(?<![\w$])do update(?![\w$])/u.test(segment));

      return allowed ? null : generic;
    }

    const view = VIEW.exec(segment);

    if (view) {
      if (this.isTable(view[2])) return generic;

      const library = this.libraryMention.exec(segment)?.[0].toLowerCase();

      if (library !== undefined)
        return `builds a view on ${library}, a library table: its rows could be changed through the view`;

      return view[1] !== undefined || joinsAtTop(segment)
        ? null
        : `builds a view on ${name} that could be written through; make it a materialized view, join it to another table, or review it and use --allow`;
    }

    const policy = POLICY.exec(segment);

    return policy !== null && !this.isTable(policy[1]) ? null : generic;
  }
}

/** Why a foreign key in `segment` would keep the library from deleting or rewriting its rows. */
function referenceProblems(segment: string): string[] {
  const reasons: string[] = [];

  for (const match of segment.matchAll(REFERENCES)) {
    const table = lastWord(match[1]);

    if (!DELETED_FROM.has(table)) continue;

    const clause = clauseAfter(segment, match.index + match[0].length);

    if (!/(?<![\w$])on delete (?:cascade|set null)(?![\w$])/u.test(clause))
      reasons.push(
        `refers to ${table} without ON DELETE CASCADE or ON DELETE SET NULL: the library deletes its rows (a sign-out, a used token, the cleanup, an unlink), and the foreign key would make those deletes fail`,
      );

    const columns = /^ ?\(([^)]*)\)/u.exec(clause)?.[1] ?? '';

    if (
      table === 'auth_token' &&
      /(?<![\w$])"?hash(?![\w$])/u.test(columns) &&
      !/(?<![\w$])on update (?:cascade|set null)(?![\w$])/u.test(clause)
    )
      reasons.push(
        'refers to auth_token (purpose, hash) without ON UPDATE CASCADE or ON UPDATE SET NULL: a new token for the same user and purpose replaces the hash, and the foreign key would make that fail',
      );
  }

  return reasons;
}

/** The reasons a statement is refused whether or not it names a protected table. */
function refusedAnyway(segment: string, literals: string, guard: Protected): string[] {
  const reasons = referenceProblems(segment);

  if (DROP_CASCADE.test(segment) && segment.endsWith(' cascade'))
    reasons.push('drops with CASCADE, which can take a protected table, column or default with it');

  if (segment.startsWith('drop owned '))
    reasons.push('drops everything a role owns, the protected tables included');

  if (/^alter schema \S+ rename to /u.test(segment))
    reasons.push('renames a schema, which moves the protected tables out of reach');

  if (SEARCH_PATH.test(segment))
    reasons.push(
      'changes the search_path of a role, a database or the server, which can put other tables in front of the protected ones',
    );

  if (STANDARD_STRINGS.test(segment) || STANDARD_STRINGS.test(literals))
    reasons.push(
      'names standard_conforming_strings: turned off, strings end elsewhere than the check reads them',
    );

  const sequence = SETVAL.test(segment) ? guard.named(literals) : null;

  if (sequence !== null) reasons.push(`touches ${sequence} through setval`);

  if (DO_BLOCK.test(segment) && !segment.includes('$$'))
    reasons.push('runs a DO block whose body is a string, which the check cannot read');

  if (FUNCTION_STRING_BODY.test(segment))
    reasons.push('defines a function whose body is a string, which the check cannot read');

  return reasons;
}

/** The problems in one migration's SQL text: an empty list when the check finds none. */
export function checkMigrationSql(
  text: string,
  options: CheckMigrationOptions = {},
): MigrationProblem[] {
  const guard = new Protected([
    ...LIBRARY_TABLES,
    ...(options.userTable ? [userTableOf(options.userTable)] : []),
  ]);

  const read = migrationStatements(text);

  const check = (statement: Statement, breaks: RegExp): MigrationProblem[] => {
    const reasons = new Set<string>();

    for (const part of statement.text.split(breaks)) {
      const segment = part.trim();

      // Between two control words (`BEGIN`, `THEN`) there is often nothing.
      if (segment === '') continue;

      for (const reason of refusedAnyway(segment, statement.literals, guard)) reasons.add(reason);

      const name = guard.named(segment);
      const refusal = name === null ? null : guard.refusal(segment, name);

      if (refusal !== null) reasons.add(refusal);
    }

    const shown = statement.text.replaceAll(QUOTED_SEPARATOR, ' ');

    return [...reasons].map((reason) => ({ statement: shown, reason }));
  };

  const problems = [
    ...read.statements.flatMap((statement) => check(statement, TOP_BREAK)),
    ...read.bodyStatements.flatMap((statement) => check(statement, BODY_BREAK)),
  ];

  const rest = (reason: string) => problems.push({ statement: '(the rest of the file)', reason });

  if (read.unicodeName)
    rest('has a U& quoted name, which the check does not decode, so the rest cannot be checked');

  if (read.backslashQuote)
    rest(
      "has a string with a backslash before a quote, which PostgreSQL reads otherwise when standard_conforming_strings is off, so the rest cannot be checked (write it as an E string with each backslash doubled, such as E'C:\\\\temp\\\\', or review the file and leave it out with --allow)",
    );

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
