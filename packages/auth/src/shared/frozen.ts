/**
 * Read-only copies of values handed to code the core does not own (hooks), so
 * what they are shown cannot be written to, and nothing they keep a reference
 * to reaches what the core goes on to use.
 */

/**
 * Freezes `value` and every object reachable from it, in place. Typed arrays
 * and other buffer views are left as they are (freezing a non-empty one
 * throws). Map and Set entries stay writable: freezing covers own properties
 * only.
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
