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
function frozenPlain(value: unknown, seen: Copies, depth: number, depthOf: DepthRule): unknown {
  if (typeof value !== 'object' || value === null) return value;

  const prototype = Object.getPrototypeOf(value) as object | null;
  const isArray = Array.isArray(value);

  if (!isArray && prototype !== Object.prototype && prototype !== null) return value;

  const known = seen.get(value);

  // An object reached again is copied once and shared. Under the `json` rule
  // (a session, which the stores write as JSON, every path spelled out) its
  // deepest level counts from here too; under `path` (a user, never
  // serialised) only the path it was first reached on counts.
  if (known) {
    if (depthOf === 'json' && depth + known.height > MAX_VIEW_DEPTH) throw new ViewTooDeepError();

    return known.copy;
  }

  if (depth > MAX_VIEW_DEPTH) throw new ViewTooDeepError();

  const copy: object = isArray ? [] : (Object.create(prototype) as object);
  // Height 0 while the copy is in progress, so a back reference of a cycle
  // adds nothing: a user may hold one (the `path` rule never counts it), and
  // a session holding one cannot be written as JSON at all, which the store
  // reports when it writes it.
  const entry = { copy, height: 0 };
  let height = 0;

  seen.set(value, entry);

  copyFields(
    value,
    copy,
    () => false,
    (field) => {
      const copied = frozenPlain(field, seen, depth + 1, depthOf);
      const below = typeof field === 'object' && field !== null ? seen.get(field) : undefined;

      if (below) height = Math.max(height, below.height + 1);

      return copied;
    },
  );

  entry.height = height;

  return Object.freeze(copy);
}

/** Plain objects copied so far, each with how many levels of plain data it holds below it. */
type Copies = WeakMap<object, { readonly copy: object; height: number }>;

/**
 * How deep shared plain data counts: `path`, at the depth it is first reached
 * (a user, which is never serialised); `json`, at its deepest path, as a JSON
 * store writes it out (a session).
 */
export type DepthRule = 'path' | 'json';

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
 * `MAX_VIEW_DEPTH`, counted by `depthOf`, throws `ViewTooDeepError`.
 */
export function frozenView<T extends object>(
  value: T,
  pins: Readonly<Record<string, unknown>> = {},
  depthOf: DepthRule = 'path',
): T {
  const view = Object.create(Object.getPrototypeOf(value) as object | null) as T;
  const seen: Copies = new WeakMap([[value, { copy: view, height: 0 }]]);

  copyFields(
    value,
    view,
    (key) => typeof key === 'string' && Object.hasOwn(pins, key),
    (field) => frozenPlain(field, seen, 1, depthOf),
  );

  for (const [key, pinned] of Object.entries(pins)) pin(view, key, pinned);

  return Object.freeze(view);
}

/** Views `frozenView` made: frozen and pinned already, so viewing one again returns it. */
const views = new WeakSet<object>();

/**
 * A frozen view of `value` (`frozenView`), or a refusal: `too_deep` for plain
 * data nested deeper than `MAX_VIEW_DEPTH`, `not_readable` when reading a
 * field throws (an own getter of a broken object). A view this module made is
 * returned as it is.
 */
export function tryFrozenView<T extends object>(
  value: T,
  pins?: Readonly<Record<string, unknown>>,
  depthOf?: DepthRule,
): AuthResult<T> {
  if (views.has(value)) return ok(value);

  try {
    const view = frozenView(value, pins, depthOf);

    views.add(view);

    return ok(view);
  } catch (error) {
    return fail('forbidden', error instanceof ViewTooDeepError ? 'too_deep' : 'not_readable');
  }
}

/**
 * The user as the hooks and the writes after them read it: `frozenView`, with
 * `id` and `email` read once from the caller's object (through a getter if it
 * has one) and pinned as data, so no hook can steer what a factor check, a
 * write, the mint or a lockout key read. Refused: a user whose id is not a
 * string (`user_id_not_text`), one nested too deep (`user_too_deep`), and one
 * whose fields throw when read (`user_not_readable`).
 */
export function frozenUser<U extends { readonly id: string; readonly email: string }>(
  user: U,
): AuthResult<U> {
  if (views.has(user)) return ok(user);

  let id: unknown;
  let email: unknown;

  try {
    ({ id, email } = user);
  } catch {
    return fail('forbidden', 'user_not_readable');
  }

  if (typeof id !== 'string') return fail('forbidden', 'user_id_not_text');

  const view = tryFrozenView(user, { id, email });

  return view.ok ? view : fail('forbidden', `user_${view.reason}`);
}

/**
 * A view with `fields` set over it: frozen, and known to this module as a
 * view, so it is not viewed again. `view` must be one this module made (its
 * fields are data, so the spread cannot throw); `fields` must be plain values.
 */
export function viewWith<T extends object>(view: T, fields: Partial<T>): T {
  const next = Object.freeze({ ...view, ...fields });

  views.add(next);

  return next;
}

/** The id of a user object, when it reads as text without throwing. */
export function readableId(user: { readonly id: string }): string | undefined {
  try {
    const { id } = user;

    return typeof id === 'string' ? id : undefined;
  } catch {
    return undefined;
  }
}
