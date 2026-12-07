import { describe, expect, it } from 'vitest';

import {
  deepFreeze,
  frozenCopy,
  frozenUser,
  frozenView,
  MAX_VIEW_DEPTH,
  tryFrozenView,
  ViewTooDeepError,
} from '../../src/shared/frozen';

describe('frozenCopy', () => {
  it('freezes every nested object and array of a copy, and leaves the original writable', () => {
    const original = { role: 'member', scopes: ['read'], nested: { at: new Date(0) } };
    const copy = frozenCopy(original);

    expect(copy).toEqual(original);
    expect(copy).not.toBe(original);
    expect(Object.isFrozen(copy)).toBe(true);
    expect(Object.isFrozen(copy.scopes)).toBe(true);
    expect(Object.isFrozen(copy.nested)).toBe(true);

    expect(() => {
      (copy as { role: string }).role = 'admin';
    }).toThrow(TypeError);

    expect(() => copy.scopes.push('write')).toThrow(TypeError);

    original.role = 'admin';
    expect(copy.role).toBe('member');
  });

  it('copes with cycles and leaves typed arrays as they are', () => {
    const cyclic: { self?: unknown; bytes: Uint8Array } = { bytes: new Uint8Array([1, 2]) };

    cyclic.self = cyclic;

    const frozen = deepFreeze(cyclic);

    expect(Object.isFrozen(frozen)).toBe(true);
    expect(frozen.self).toBe(frozen);
    expect(Object.isFrozen(frozen.bytes)).toBe(false);
  });
});

describe('frozenView', () => {
  it('keeps the prototype and own fields of a class instance, frozen, and leaves the original alone', () => {
    class Member {
      #secret = 'kept out';
      constructor(
        public id: string,
        public email: string,
      ) {}

      label() {
        return `${this.id} <${this.email}>`;
      }

      secret() {
        return this.#secret;
      }
    }

    const member = new Member('u1', 'ada@example.com');
    const view = frozenView(member);

    expect(view).toBeInstanceOf(Member);
    expect(view).not.toBe(member);
    expect(view.label()).toBe('u1 <ada@example.com>');
    expect(Object.isFrozen(view)).toBe(true);

    expect(() => {
      view.id = 'u2';
    }).toThrow(TypeError);

    // Private fields are not copied.
    expect(() => view.secret()).toThrow(TypeError);

    member.id = 'u3';
    expect(view.id).toBe('u1');
  });

  it('copies nested plain data deep and frozen, and shares class instances', () => {
    const at = new Date(0);
    const user = { id: 'u1', profile: { roles: ['admin'] }, at };
    const view = frozenView(user);

    expect(view.profile).not.toBe(user.profile);
    expect(Object.isFrozen(view.profile.roles)).toBe(true);
    expect(() => view.profile.roles.push('member')).toThrow(TypeError);

    user.profile.roles.length = 0;
    expect(view.profile.roles).toEqual(['admin']);

    // A class instance is shared, and stays writable.
    expect(view.at).toBe(at);
  });

  it('keeps non-enumerable and symbol-keyed own fields, and runs no setter of the prototype', () => {
    let calls = 0;
    const tag = Symbol('tag');

    class Guarded {
      constructor() {
        Object.defineProperty(this, 'hidden', { value: 1, enumerable: false });
        Object.defineProperty(this, 'label', { value: 'x', enumerable: true });
        Object.defineProperty(this, tag, { value: 'tagged', enumerable: true });
      }

      set label(_value: string) {
        calls++;
      }
    }

    const view = frozenView(new Guarded()) as unknown as {
      hidden: number;
      label: string;
      [tag]: string;
    };

    expect(view.hidden).toBe(1);
    expect(Object.getOwnPropertyDescriptor(view, 'hidden')?.enumerable).toBe(false);
    expect(view.label).toBe('x');
    expect(view[tag]).toBe('tagged');
    expect(calls).toBe(0);
  });

  it('keeps a getter of the prototype working over a non-enumerable own field', () => {
    class RoleUser {
      constructor(role: string) {
        Object.defineProperty(this, '_role', { value: role, enumerable: false, writable: true });
      }

      get role(): string {
        return (this as unknown as { _role: string })._role;
      }
    }

    expect(frozenView(new RoleUser('admin')).role).toBe('admin');
  });

  it('refuses plain data nested deeper than the cap, without overflowing the stack', () => {
    let deep: Record<string, unknown> = {};
    const root = { id: 'u1', email: 'ada@example.com', nested: deep };

    for (let level = 0; level < 100_000; level++) {
      const next = {};

      deep['next'] = next;
      deep = next;
    }

    expect(() => frozenView(root)).toThrow(ViewTooDeepError);
    expect(frozenUser(root)).toMatchObject({ ok: false, reason: 'user_too_deep' });
    expect(() => frozenView({ shallow: { a: [1, 2] } })).not.toThrow();
  });
});

describe('a field whose getter throws', () => {
  const throwing = (key: string) =>
    Object.defineProperty({ id: 'user-1', email: 'ada@example.com' }, key, {
      enumerable: true,
      get() {
        throw new Error('not readable');
      },
    });

  it('is a refusal, not a throw', () => {
    expect(tryFrozenView(throwing('profile'))).toMatchObject({
      ok: false,
      code: 'forbidden',
      reason: 'not_readable',
    });

    expect(frozenUser(throwing('profile'))).toMatchObject({
      ok: false,
      reason: 'user_not_readable',
    });
  });

  it('is a refusal for the id or the email as well', () => {
    expect(frozenUser(throwing('id'))).toMatchObject({ ok: false, reason: 'user_not_readable' });
    expect(frozenUser(throwing('email'))).toMatchObject({ ok: false, reason: 'user_not_readable' });
  });
});

describe('frozenUser', () => {
  it('pins the id and the email a getter answered, over the getter', () => {
    class BoxUser {
      box = { id: 'u1', email: 'ada@example.com' };
      emailVerified = true;

      get id() {
        return this.box.id;
      }

      get email() {
        return this.box.email;
      }
    }

    const user = new BoxUser();
    const frozen = frozenUser(user);

    if (!frozen.ok) throw new Error(frozen.reason);

    const view = frozen.value;

    user.box.id = 'u2';
    user.box.email = 'eve@example.com';

    expect(view.id).toBe('u1');
    expect(view.email).toBe('ada@example.com');
    expect(Object.getOwnPropertyDescriptor(view, 'id')).toMatchObject({ writable: false });
    expect(view).toBeInstanceOf(BoxUser);
  });

  it('refuses a user whose id is not a string', () => {
    expect(frozenUser({ id: 42, email: 'ada@example.com' } as never)).toMatchObject({
      ok: false,
      reason: 'user_id_not_text',
    });
  });
});

describe('plain data reached on more than one path', () => {
  /** `levels` nested plain objects, and the deepest of them. */
  function chain(levels: number): { root: Record<string, unknown>; tail: Record<string, unknown> } {
    const root: Record<string, unknown> = {};
    let tail = root;

    for (let depth = 1; depth < levels; depth++) {
      const next: Record<string, unknown> = {};

      tail['next'] = next;
      tail = next;
    }

    return { root, tail };
  }

  /** A user holding `shared` shallow, and again under 20 more levels. */
  function sharedUser() {
    const shared = chain(MAX_VIEW_DEPTH - 10).root;
    const wrapped = chain(20);

    wrapped.tail['shared'] = shared;

    return { id: 'user-1', email: 'ada@example.com', a: shared, b: wrapped.root };
  }

  it('counts for a user only on the path it is first reached on', () => {
    expect(frozenUser(sharedUser())).toMatchObject({ ok: true });
  });

  it('counts for a session at its deepest path, as a JSON store writes it', () => {
    expect(tryFrozenView({ attributes: sharedUser() }, {}, 'json')).toMatchObject({
      ok: false,
      reason: 'too_deep',
    });
  });

  it('never refuses or counts the back reference of a cycle', () => {
    const { root, tail } = chain(MAX_VIEW_DEPTH - 2);

    tail['back'] = root;

    const user = { id: 'user-1', email: 'ada@example.com', profile: root };

    expect(frozenUser(user)).toMatchObject({ ok: true });

    expect(tryFrozenView({ attributes: { profile: root } }, {}, 'json')).toMatchObject({
      ok: true,
    });
  });
});
