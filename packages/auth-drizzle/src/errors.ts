/**
 * What the stores let out of a failed statement.
 *
 * Drizzle wraps a driver error in a `DrizzleQueryError` whose message prints
 * the statement and every bound parameter, and keeps both on the error (a
 * new password hash, a token hash, an email address). The core logs the
 * message of some failures (a rehash that failed), so no store rethrows that
 * error as it is: it becomes an error that names the store and the write and
 * carries only the SQLSTATE code. The driver error (its `detail` repeats the
 * duplicate key) is not kept either. A failure without a SQLSTATE (the
 * connection refused, a timeout) keeps the driver's error as its `cause`,
 * which names no statement, so the app still sees why the database was
 * unreachable.
 */

/** PostgreSQL's unique_violation. */
export const UNIQUE_VIOLATION = '23505';

/** The SQLSTATE of a failed statement, on the error or on the driver error Drizzle wrapped. */
export function sqlState(error: unknown, depth = 0): string | undefined {
  if (typeof error !== 'object' || error === null || depth > 2) return undefined;

  if ('code' in error && typeof error.code === 'string' && /^[0-9A-Z]{5}$/u.test(error.code))
    return error.code;

  return sqlState('cause' in error ? error.cause : undefined, depth + 1);
}

/** True for Drizzle's query error (it carries `query` and `params`), with no runtime import. */
function isQueryError(error: unknown): boolean {
  return error instanceof Error && 'query' in error && 'params' in error;
}

/**
 * A failed statement's error, without the statement, its parameters and the
 * driver's message. Anything that is not a statement error (an outage) is
 * returned as it is.
 */
export function withoutStatement(error: unknown, store: string, write: string): unknown {
  const code = sqlState(error);

  if (code === undefined && !isQueryError(error)) return error;

  const cause = code === undefined && error instanceof Error ? error.cause : undefined;

  return Object.assign(
    new Error(
      code
        ? `Drizzle ${store}: the database refused the ${write} (SQLSTATE ${code}); check the tables and the column map against your schema`
        : `Drizzle ${store}: the ${write} failed before the database answered`,
      cause === undefined ? undefined : { cause },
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
