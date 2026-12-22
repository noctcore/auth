/**
 * Calls an app port nobody awaits, so that neither a throw nor a rejection
 * leaves it. The ports are typed to return nothing, but an async function
 * type-checks as one too, and its rejected promise, left alone, is an
 * unhandled rejection, which ends a Node process by default.
 */
export function guardedCall(call: () => unknown, failed: (error: unknown) => void): void {
  try {
    const result = call();

    if (isThenable(result)) Promise.resolve(result).catch(failed);
  } catch (error) {
    failed(error);
  }
}

function isThenable(value: unknown): value is PromiseLike<unknown> {
  return (
    (typeof value === 'object' || typeof value === 'function') &&
    value !== null &&
    typeof (value as { then?: unknown }).then === 'function'
  );
}
