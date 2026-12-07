/**
 * Read-only copies of values handed to code the core does not own (hooks), so
 * what they are shown cannot be written to, and nothing they keep a reference
 * to reaches what the core goes on to use.
 */
import { fail, ok, type AuthResult } from './errors';

/**
 * Freezes `value` and every object reachable from it, in place, walking with
 * a stack of its own so a deep value cannot overflow the call stack. Freezing
 * covers own properties only, so what lives in internal slots stays
 * writable: Map and Set entries, the bytes of typed arrays and other buffer
 * views (left unfrozen, since freezing a non-empty one throws), and a Date's
 * time (`setTime`).
 */
export function deepFreeze<T>(value: T): T {
  const seen = new WeakSet<object>();
  const pending: unknown[] = [value];

  while (pending.length > 0) {
    const next = pending.pop();

    if (typeof next !== 'object' || next === null || ArrayBuffer.isView(next)) continue;
    if (seen.has(next)) continue;

    seen.add(next);
    Object.freeze(next);

    for (const key of Reflect.ownKeys(next))
      pending.push((next as Record<PropertyKey, unknown>)[key]);
  }

  return value;
}

/** A deep copy of `value`, frozen throughout: writing to it throws in strict code. */
export function frozenCopy<T>(value: T): T {
  return deepFreeze(structuredClone(value));
}

/** How deep `frozenView` copies plain data before it refuses the value. */
export const MAX_VIEW_DEPTH = 64;

/** Thrown by `frozenView` for plain data nested deeper than `MAX_VIEW_DEPTH`. */
export class ViewTooDeepError extends Error {
  override readonly name = 'ViewTooDeepError';

  constructor() {
    super(`nested deeper than ${MAX_VIEW_DEPTH} levels`);
  }
}

/** Defines `key` on `target` as an own, read-only data property. */
function pin(target: object, key: PropertyKey, value: unknown, enumerable = true): void {
  Object.defineProperty(target, key, { value, enumerable, writable: false, configurable: false });
}

/**
 * Copies every own field of `source` onto `target` as read-only data, its
 * enumerability kept: string and symbol keys, enumerable or not, an own
 * getter read once. An array's `length` follows from its elements.
 */
function copyFields(
  source: object,
  target: object,
  skip: (key: PropertyKey) => boolean,
  copy: (value: unknown) => unknown,
): void {
  const isArray = Array.isArray(source);

  for (const key of Reflect.ownKeys(source)) {
    if (skip(key) || (isArray && key === 'length')) continue;

    const enumerable = Object.getOwnPropertyDescriptor(source, key)?.enumerable ?? false;

    pin(target, key, copy((source as Record<PropertyKey, unknown>)[key]), enumerable);
  }
}

/**
 * A frozen copy of plain data: plain objects (prototype `Object.prototype` or
 * null, of this realm) and arrays are copied field by field, deep, and
 * frozen; any other value, a class instance or an object of another realm
 * included, is returned as it is, shared.
 */
function frozenPlain(value: unknown, seen: WeakMap<object, object>, depth: number): unknown {
  if (typeof value !== 'object' || value === null) return value;

  const prototype = Object.getPrototypeOf(value) as object | null;
  const isArray = Array.isArray(value);

  if (!isArray && prototype !== Object.prototype && prototype !== null) return value;

  const known = seen.get(value);

  if (known) return known;
  if (depth > MAX_VIEW_DEPTH) throw new ViewTooDeepError();

  const copy: object = isArray ? [] : (Object.create(prototype) as object);

  seen.set(value, copy);

  copyFields(
    value,
    copy,
    () => false,
    (field) => frozenPlain(field, seen, depth + 1),
  );

  return Object.freeze(copy);
}

/**
 * A frozen copy of `value` with the same prototype, for an object the core
 * does not own and that may be a class instance (the user, a session). Its
 * own fields (string and symbol keys, enumerable or not) are read once and
 * defined as read-only data, so no setter of the prototype runs and a getter
 * of the prototype that reads them still works; plain objects and arrays
 * among them are copied deep and frozen. Shared with the original, and still
 * writable: class instances among the fields (a Date, a Map, a library's
 * object) and objects of another realm. An array subclass among them becomes
 * a plain array. Private class fields (`#field`) are not copied, so a getter
 * or method of the prototype that reads one throws on the view. `pins` are
 * defined last, over any field of the same name, so a getter of the
 * prototype cannot answer for them. Plain data nested deeper than
 * `MAX_VIEW_DEPTH` throws `ViewTooDeepError`.
 */
export function frozenView<T extends object>(
  value: T,
  pins: Readonly<Record<string, unknown>> = {},
): T {
  const view = Object.create(Object.getPrototypeOf(value) as object | null) as T;
  const seen = new WeakMap<object, object>([[value, view]]);

  copyFields(
    value,
    view,
    (key) => typeof key === 'string' && Object.hasOwn(pins, key),
    (field) => frozenPlain(field, seen, 1),
  );

  for (const [key, pinned] of Object.entries(pins)) pin(view, key, pinned);

  return Object.freeze(view);
}

/**
 * A frozen view of `value` (`frozenView`), or `too_deep` for plain data nested
 * deeper than `MAX_VIEW_DEPTH`.
 */
export function tryFrozenView<T extends object>(
  value: T,
  pins?: Readonly<Record<string, unknown>>,
): AuthResult<T> {
  try {
    return ok(frozenView(value, pins));
  } catch (error) {
    if (error instanceof ViewTooDeepError) return fail('forbidden', 'too_deep');

    throw error;
  }
}

/**
 * The user as the hooks and the writes after them read it: `frozenView`, with
 * `id` and `email` read once from the caller's object (through a getter if it
 * has one) and pinned as data, so no hook can steer what a factor check, a
 * write, the mint or a lockout key read. A user whose id is not a string is
 * refused (`user_id_not_text`), and so is one nested too deep
 * (`user_too_deep`).
 */
export function frozenUser<U extends { readonly id: string; readonly email: string }>(
  user: U,
): AuthResult<U> {
  const { id, email } = user;

  if (typeof id !== 'string') return fail('forbidden', 'user_id_not_text');

  const view = tryFrozenView(user, { id, email });

  return view.ok ? view : fail('forbidden', 'user_too_deep');
}
