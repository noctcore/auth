/**
 * The marker an implementation carries when it must not serve real users:
 * the in-memory stores, the recording mailer and audit sink and the plain
 * hasher of `@noctcore/auth/testing`, or an app's own console mailer. The
 * production check (`checkProduction`) reads it instead of guessing from a
 * class name, so a store or mailer is reported only when it says so itself.
 *
 * The key is `Symbol.for(...)`, the same symbol in every copy of the package
 * (an ESM and a CommonJS build loaded side by side included). The marker is
 * an enumerable own property wherever it is set (the class field of the
 * in-memory stores, `markNotForProduction`), so an object spread keeps it.
 * A wrapper that builds a new object without it (a proxy class, a decorator
 * that copies methods) hides it, and the check then reads the wrapper as
 * durable: mark the wrapper too.
 */

/** The property a not-for-production implementation carries; its value says why. */
export const NOT_FOR_PRODUCTION: unique symbol = Symbol.for('@noctcore/auth.notForProduction');

/** An implementation that says it must not serve real users, and why. */
export interface NotForProduction {
  readonly [NOT_FOR_PRODUCTION]: string;
}

/**
 * Marks `value` as not for production (a console mailer, an in-memory store
 * of your own) and returns it, so the production check reports it. `reason`
 * is shown in the finding, so keep it short and free of secrets:
 * `'writes mail to stdout'`.
 */
export function markNotForProduction<T extends object>(value: T, reason: string): T {
  Object.defineProperty(value, NOT_FOR_PRODUCTION, { value: reason, enumerable: true });

  return value;
}

/** Why `value` is not for production, or undefined when it carries no marker. */
export function notForProductionReason(value: unknown): string | undefined {
  if ((typeof value !== 'object' && typeof value !== 'function') || value === null)
    return undefined;

  const reason: unknown = (value as Partial<NotForProduction>)[NOT_FOR_PRODUCTION];

  return typeof reason === 'string' ? reason : undefined;
}
