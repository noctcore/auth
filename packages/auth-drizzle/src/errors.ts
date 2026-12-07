/**
 * What the stores let out of a failed statement.
 *
 * Drizzle wraps a driver error in a `DrizzleQueryError` whose message prints
 * the statement and every bound parameter, and keeps both on the error (a
 * new password hash, a token hash, an email address). The driver error is no
 * better: a duplicate key's `detail` repeats the key, and postgres.js
 * decorates every error of an in-flight query, a refused connection
 * included, with `query`, `parameters`, `args` and `types`. The core logs
 * the message of some failures (a rehash that failed), and an app's logger
 * or error tracker prints whatever an error carries, causes included.
 *
 * So no store rethrows either error. Every failure becomes a
 * `DrizzleAuthStoreError` that names the store and the write. A refused
 * statement carries only its SQLSTATE `code`. A failure without one (the
 * connection refused, a timeout) gets a fresh `cause` built from the driver
 * error's system fields only (`code`, `errno`, `syscall`, `address`,
 * `port`), each copied only when it is a plain identifier or number, with a
 * message made from those fields: never the driver's own message, which is
 * free text the stores cannot vouch for.
 */

/** PostgreSQL's unique_violation. */
export const UNIQUE_VIOLATION = '23505';

/** Five characters of SQLSTATE: digits and capitals, at least one digit (so not `EPIPE`). */
const SQLSTATE = /^(?=[A-Z]*\d)[0-9A-Z]{5}$/u;

/** A value safe to copy onto the fresh cause: an identifier, an address, or a number. */
const SAFE_FIELD = /^[\w.:-]{1,64}$/u;

const field = (error: object, key: string): unknown => (error as Record<string, unknown>)[key];

/** The SQLSTATE of a failed statement, on the error or on the driver error Drizzle wrapped. */
export function sqlState(error: unknown, depth = 0): string | undefined {
  if (typeof error !== 'object' || error === null || depth > 2) return undefined;

  const code = field(error, 'code');

  // A system error (a socket's) names its syscall; its code is an errno name.
  if (typeof code === 'string' && SQLSTATE.test(code) && field(error, 'syscall') === undefined)
    return code;

  return sqlState(field(error, 'cause'), depth + 1);
}

/** True for Drizzle's query error (it carries `query` and `params`), with no runtime import. */
function isQueryError(error: unknown): error is Error {
  return error instanceof Error && 'query' in error && 'params' in error;
}

/** The fields of a driver error that say why it failed and carry no data. */
function systemFields(error: unknown): Record<string, string | number> {
  const fields: Record<string, string | number> = {};

  if (typeof error !== 'object' || error === null) return fields;

  for (const key of ['code', 'errno', 'syscall', 'address', 'port']) {
    const value = field(error, key);

    if (
      (typeof value === 'number' && Number.isFinite(value)) ||
      (typeof value === 'string' && SAFE_FIELD.test(value))
    )
      fields[key] = value;
  }

  return fields;
}

/** A cause holding only the driver error's system fields, with a message made from them. */
function freshCause(driverError: unknown): Error {
  const fields = systemFields(driverError);

  const at =
    fields['address'] === undefined
      ? ''
      : ` ${fields['address']}${fields['port'] === undefined ? '' : `:${fields['port']}`}`;

  const what = [fields['syscall'], fields['code'] ?? fields['errno']].filter(Boolean).join(' ');

  return Object.assign(new Error(what ? `${what}${at}` : 'the driver error had no code'), {
    name: 'DrizzleDriverError',
    ...fields,
  });
}

/**
 * A failed statement's error, without the statement, its parameters or the
 * driver's message (see the module comment).
 */
export function withoutStatement(error: unknown, store: string, write: string): Error {
  const code = sqlState(error);
  const driverError = isQueryError(error) ? error.cause : error;

  return Object.assign(
    new Error(
      code
        ? `Drizzle ${store}: the database refused the ${write} (SQLSTATE ${code}); check the tables and the column map against your schema`
        : `Drizzle ${store}: the ${write} failed before the database answered`,
      code ? undefined : { cause: freshCause(driverError) },
    ),
    { name: 'DrizzleAuthStoreError' },
    code ? { code } : {},
  );
}

/** Runs one statement and rethrows its failure without the statement (see `withoutStatement`). */
export async function guarded<T>(store: string, write: string, run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (error) {
    throw withoutStatement(error, store, write);
  }
}
