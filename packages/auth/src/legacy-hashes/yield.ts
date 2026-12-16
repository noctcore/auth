/**
 * Hands the event loop back with a macrotask, for the verifiers that compute
 * in JavaScript (bcrypt, and scrypt where there is no native one): other
 * requests and timers run before the next slice of the work.
 */

/**
 * `setImmediate` where it runs after pending I/O and timers (Node, Bun,
 * workerd with `nodejs_compat`), else `setTimeout(0)`. Deno has
 * `setImmediate` but runs it ahead of its timers (a 0 ms interval waited
 * 125 ms during a cost 12 bcrypt verify, measured), so Deno takes `setTimeout`.
 */
export function yieldToEventLoop(): Promise<void> {
  const host = globalThis as { Deno?: unknown; setImmediate?: (callback: () => void) => unknown };

  return new Promise((resolve) => {
    if (typeof host.setImmediate === 'function' && host.Deno === undefined)
      host.setImmediate(resolve);
    else setTimeout(resolve, 0);
  });
}
