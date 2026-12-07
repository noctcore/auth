/**
 * auth-drizzle-check-migrations [--user-table <name>] [--user-columns <a,b,...>] [--user-keys <a,b,...>] [--allow <file>]... <file or folder>...
 *
 * Checks every `.sql` file it is given (folders are read recursively) with
 * `checkMigrationSql` and exits 1 when one would drop, rename or retype what
 * the stores need. Files named `*.down.sql` are rollbacks and are skipped.
 * `--user-table` adds your user table, with the columns the user store maps
 * (default `id,email,email_verified,password_hash,deleted_at`, the
 * `authUserColumns()` names, in that order), and `--user-keys` names the
 * keys of that table that must stay beyond the defaults (see
 * `CheckMigrationOptions.userTable`), such as a unique index on the email
 * under a name of your own. `--user-columns` and `--user-keys` without
 * `--user-table` are an error (exit 2): they would check nothing. A schema
 * prefix on the table name (`app.users`) is taken off.
 *
 * `--allow <file>` leaves out one file you have reviewed by hand, such as a
 * change to your own columns of the user table, which the check refuses
 * like any statement on that table that is not additive. It can be given
 * more than once, and each file left out is printed.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { checkMigrationSql, type CheckMigrationOptions } from './check-migrations';

const DEFAULT_USER_COLUMNS = ['id', 'email', 'email_verified', 'password_hash', 'deleted_at'];

function sqlFiles(path: string): string[] {
  if (!statSync(path).isDirectory()) return [path];

  return readdirSync(path)
    .sort()
    .flatMap((name) => {
      const full = join(path, name);

      if (statSync(full).isDirectory()) return sqlFiles(full);

      return name.endsWith('.sql') && !name.endsWith('.down.sql') ? [full] : [];
    });
}

/** Parses the arguments; returns the paths and the options. */
export function parseArguments(args: readonly string[]): {
  paths: string[];
  options: CheckMigrationOptions;
  /** Files left out by `--allow`, resolved. */
  allow?: string[];
  error?: string;
} {
  const paths: string[] = [];
  let userTable: string | undefined;
  let userColumns = DEFAULT_USER_COLUMNS;
  let userKeys: string[] = [];
  let userFlag: string | undefined;
  const allow: string[] = [];

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? '';

    if (arg === '--user-table') userTable = args[++i];
    else if (arg === '--user-columns') {
      userFlag = arg;
      userColumns = (args[++i] ?? '').split(',').filter(Boolean);
    } else if (arg === '--user-keys') {
      userFlag = arg;
      userKeys = (args[++i] ?? '').split(',').filter(Boolean);
    } else if (arg === '--allow') {
      const file = args[++i];

      if (file) allow.push(resolve(file));
    } else paths.push(arg);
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
      'usage: auth-drizzle-check-migrations [--user-table <name>] [--user-columns <a,b>] [--user-keys <a,b>] [--allow <file>]... <path>...',
    );

    return 2;
  }

  const files = paths.flatMap(sqlFiles);
  let refused = 0;
  let checked = 0;

  for (const file of files) {
    if (allow.includes(resolve(file))) {
      log(`${file}: left out by --allow (reviewed by hand)`);
      continue;
    }

    checked++;

    for (const problem of checkMigrationSql(readFileSync(file, 'utf8'), options)) {
      refused++;
      log(`${file}: ${problem.reason}\n  ${problem.statement}`);
    }
  }

  log(
    refused === 0
      ? `auth-drizzle: ${checked} migration file(s) keep every table and column the stores need`
      : `auth-drizzle: refused ${refused} statement(s); a migration of these tables must be additive`,
  );

  return refused === 0 ? 0 : 1;
}
