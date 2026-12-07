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

/** Defines `key` on `target` as an own, enumerable, read-only data property. */
function pin(target: object, key: PropertyKey, value: unknown): void {
  Object.defineProperty(target, key, {
    value,
    enumerable: true,
    writable: false,
    configurable: false,
  });
}

/**
 * A frozen copy of plain data: plain objects (prototype `Object.prototype` or
 * null) and arrays are copied field by field, deep, and frozen; any other
 * value, a class instance included, is returned as it is, shared.
 */
function frozenPlain(value: unknown, seen: WeakMap<object, object>): unknown {
  if (typeof value !== 'object' || value === null) return value;

  const prototype = Object.getPrototypeOf(value) as object | null;
  const isArray = Array.isArray(value);

  if (!isArray && prototype !== Object.prototype && prototype !== null) return value;

  const known = seen.get(value);

  if (known) return known;

  const copy: object = isArray ? [] : (Object.create(prototype) as object);

  seen.set(value, copy);

  for (const key of Object.keys(value))
    pin(copy, key, frozenPlain((value as Record<string, unknown>)[key], seen));

  return Object.freeze(copy);
}

/**
 * A frozen copy of `value` with the same prototype, for an object the core
 * does not own and that may be a class instance (the user). Its own
 * enumerable fields are read once and defined as read-only data (no setter
 * of the prototype runs); plain objects and arrays among them are copied
 * deep and frozen, while class instances among them (a Date, a Map, a
 * library's object) are shared with the original and stay writable.
 * Non-enumerable own fields and private class fields (`#field`) are not
 * copied, so a getter or method of the prototype that reads a private field
 * throws on the view. `pins` are defined last, over any field of the same
 * name, so a getter of the prototype cannot answer for them.
 */
export function frozenView<T extends object>(
  value: T,
  pins: Readonly<Record<string, unknown>> = {},
): T {
  const view = Object.create(Object.getPrototypeOf(value) as object | null) as T;
  const seen = new WeakMap<object, object>([[value, view]]);

  for (const key of Object.keys(value))
    if (!Object.hasOwn(pins, key))
      pin(view, key, frozenPlain((value as Record<string, unknown>)[key], seen));

  for (const [key, pinned] of Object.entries(pins)) pin(view, key, pinned);

  return Object.freeze(view);
}

/**
 * The user as every hook of an issue and the mint read it: `frozenView`, with
 * `id` and `email` read once from the caller's object (through a getter if it
 * has one) and pinned as data, so no hook can steer what the factor check,
 * the mint or the lockout key read. Null when the id is not a string: the
 * issue is refused, never minted for an id nobody checked.
 */
export function frozenUser<U extends { readonly id: string; readonly email: string }>(
  user: U,
): U | null {
  const { id, email } = user;

  if (typeof id !== 'string') return null;

  return frozenView(user, { id, email });
}
