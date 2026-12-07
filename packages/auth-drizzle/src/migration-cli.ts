/**
 * auth-drizzle-check-migrations [--user-table <name>] [--user-columns <a,b,...>] [--user-keys <a,b,...>] [--allow <file>:<sha256>]... <file or folder>...
 *
 * Checks migration files with `checkMigrationSql` and exits 1 when it
 * refuses a statement. The check catches a migration that would break or
 * empty the library's tables by mistake; it is not a security boundary
 * against someone who writes migrations on purpose to do harm, so review
 * migrations as code too. A file given by name is always checked. In a folder
 * with drizzle-kit's `meta/_journal.json`, exactly the files the journal
 * lists (`<tag>.sql`) are checked, and a listed file that is missing is an
 * error (exit 2). In a folder without one, every `.sql` file (in any case)
 * is checked, in subfolders too, except under a folder named `down`, where
 * rollbacks live; a subfolder with a journal of its own follows its journal.
 *
 * `--user-table` adds your user table, with the columns the user store maps
 * (default `id,email,email_verified,password_hash,deleted_at`, the
 * `authUserColumns()` names, in that order), and `--user-keys` names the
 * keys of that table that must stay beyond the defaults (see
 * `CheckMigrationOptions.userTable`), such as a unique index on the email
 * under a name of your own. `--user-columns` and `--user-keys` without
 * `--user-table` are an error (exit 2): they would check nothing. So is a
 * flag without its value. A schema prefix on the table name (`app.users`) is
 * taken off.
 *
 * `--allow <file>:<sha256>` leaves out one file you have reviewed by hand,
 * such as a change to your own columns of the user table, which the check
 * refuses like any statement on that table that is not additive. The hash
 * pins what you reviewed: a file whose SHA-256 differs is checked as usual.
 * It can be given more than once, and each file left out is printed.
 */
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { isAbsolute, join, relative, resolve } from 'node:path';
import { checkMigrationSql, type CheckMigrationOptions } from './check-migrations';

const DEFAULT_USER_COLUMNS = ['id', 'email', 'email_verified', 'password_hash', 'deleted_at'];

const FLAGS = ['--user-table', '--user-columns', '--user-keys', '--allow'];

/** A folder that cannot be checked as asked: the command exits 2. */
class Misuse extends Error {}

/** The files a drizzle-kit journal lists, in its order. */
function journalFiles(folder: string, journal: string): string[] {
  let entries: unknown;

  try {
    entries = (JSON.parse(readFileSync(journal, 'utf8')) as { entries?: unknown }).entries;
  } catch {
    throw new Misuse(`${journal}: not valid JSON`);
  }

  if (!Array.isArray(entries)) throw new Misuse(`${journal}: has no entries list`);

  return entries.map((entry: unknown) => {
    const tag = (entry as { tag?: unknown } | null)?.tag;

    if (typeof tag !== 'string') throw new Misuse(`${journal}: an entry has no tag`);

    const file = join(folder, `${tag}.sql`);
    const inside = relative(folder, file);

    if (inside.startsWith('..') || isAbsolute(inside))
      throw new Misuse(`${journal}: the tag ${tag} points outside ${folder}`);

    if (!existsSync(file)) throw new Misuse(`${journal}: lists ${tag}, but ${file} is missing`);

    return file;
  });
}

/** The files to check under `path` (see the module comment). */
function sqlFiles(path: string): string[] {
  if (!statSync(path).isDirectory()) return [path];

  const journal = join(path, 'meta', '_journal.json');

  if (existsSync(journal)) return journalFiles(path, journal);

  return readdirSync(path)
    .sort()
    .flatMap((name) => {
      const full = join(path, name);

      if (statSync(full).isDirectory()) return name.toLowerCase() === 'down' ? [] : sqlFiles(full);

      return /\.sql$/iu.test(name) ? [full] : [];
    });
}

/** A file reviewed by hand, with the SHA-256 of what was reviewed. */
interface Allowed {
  readonly path: string;
  readonly sha256: string;
}

function sha256Of(file: string): string {
  return createHash('sha256').update(readFileSync(file)).digest('hex');
}

/** Parses the arguments; returns the paths and the options. */
export function parseArguments(args: readonly string[]): {
  paths: string[];
  options: CheckMigrationOptions;
  /** Files left out by `--allow`, resolved, with the hash of what was reviewed. */
  allow?: Allowed[];
  error?: string;
} {
  const paths: string[] = [];
  let userTable: string | undefined;
  let userColumns = DEFAULT_USER_COLUMNS;
  let userKeys: string[] = [];
  let userFlag: string | undefined;
  const allow: Allowed[] = [];

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? '';

    if (!FLAGS.includes(arg)) {
      paths.push(arg);
      continue;
    }

    const value = args[++i] ?? '';

    if (value === '' || value.startsWith('--'))
      return { paths, options: {}, error: `${arg} needs a value` };

    if (arg === '--user-table') userTable = value;
    else if (arg === '--allow') {
      // Split at the last colon: a Windows path has one of its own.
      const pinned = /^(.+):([0-9a-f]{64})$/iu.exec(value);

      if (!pinned)
        return {
          paths,
          options: {},
          error: `--allow needs <file>:<sha256>, the SHA-256 of the file as you reviewed it (got ${value})`,
        };

      allow.push({ path: resolve(pinned[1] ?? ''), sha256: (pinned[2] ?? '').toLowerCase() });
    } else {
      userFlag = arg;

      const list = value.split(',').filter(Boolean);

      if (arg === '--user-columns') userColumns = list;
      else userKeys = list;
    }
  }

  if (userFlag && !userTable)
    return { paths, options: {}, error: `${userFlag} needs --user-table <name>` };

  return {
    paths,
    ...(allow.length > 0 ? { allow } : {}),
    options: userTable
      ? {
          userTable: {
            name: userTable,
            columns: userColumns,
            ...(userKeys.length > 0 ? { constraints: userKeys } : {}),
          },
        }
      : {},
  };
}

/** Runs the check; returns the exit code. */
export function run(args: readonly string[], log: (line: string) => void): number {
  const { paths, options, allow = [], error: misuse } = parseArguments(args);

  if (misuse) {
    log(`auth-drizzle-check-migrations: ${misuse}`);

    return 2;
  }

  if (paths.length === 0) {
    log(
      'usage: auth-drizzle-check-migrations [--user-table <name>] [--user-columns <a,b>] [--user-keys <a,b>] [--allow <file>:<sha256>]... <path>...',
    );

    return 2;
  }

  let files: string[];

  try {
    files = paths.flatMap(sqlFiles);
  } catch (error) {
    if (!(error instanceof Misuse)) throw error;

    log(`auth-drizzle-check-migrations: ${error.message}`);

    return 2;
  }

  let refused = 0;
  let checked = 0;

  for (const file of files) {
    const allowed = allow.find((entry) => entry.path === resolve(file));

    if (allowed) {
      const now = sha256Of(file);

      if (now === allowed.sha256) {
        log(`${file}: left out by --allow (reviewed by hand)`);
        continue;
      }

      log(`${file}: changed since it was reviewed (its SHA-256 is now ${now}), so it is checked`);
    }

    checked++;

    for (const problem of checkMigrationSql(readFileSync(file, 'utf8'), options)) {
      refused++;
      log(`${file}: ${problem.reason}\n  ${problem.statement}`);
    }
  }

  log(
    refused === 0
      ? `auth-drizzle: ${checked} migration file(s) pass the check`
      : `auth-drizzle: refused ${refused} statement(s); a migration of these tables must be additive`,
  );

  return refused === 0 ? 0 : 1;
}
