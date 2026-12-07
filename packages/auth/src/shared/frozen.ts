/**
 * Read-only copies of values handed to code the core does not own (hooks), so
 * what they are shown cannot be written to, and nothing they keep a reference
 * to reaches what the core goes on to use.
 */

/**
 * Freezes `value` and every object reachable from it, in place. Freezing
 * covers own properties only, so what lives in internal slots stays
 * writable: Map and Set entries, the bytes of typed arrays and other buffer
 * views (left unfrozen, since freezing a non-empty one throws), and a Date's
 * time (`setTime`).
 */
export function deepFreeze<T>(value: T, seen: WeakSet<object> = new WeakSet()): T {
  if (typeof value !== 'object' || value === null || ArrayBuffer.isView(value)) return value;
  if (seen.has(value)) return value;

  seen.add(value);
  Object.freeze(value);

  for (const key of Reflect.ownKeys(value))
    deepFreeze((value as Record<PropertyKey, unknown>)[key], seen);

  return value;
}

/** A deep copy of `value`, frozen throughout: writing to it throws in strict code. */
export function frozenCopy<T>(value: T): T {
  return deepFreeze(structuredClone(value));
}

/**
 * A frozen shallow copy of `value` with the same prototype: its own
 * enumerable fields, read once. For an object the core does not own and may
 * be a class instance (the user): methods on the prototype still work, but
 * private class fields are not copied, and nested objects are shared with
 * the original, not frozen.
 */
export function frozenView<T extends object>(value: T): T {
  return Object.freeze(
    Object.assign(Object.create(Object.getPrototypeOf(value) as object), value) as T,
  );
}
