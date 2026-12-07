import { describe, expect, it } from 'vitest';

import { deepFreeze, frozenCopy, frozenUser, frozenView } from '../../src/shared/frozen';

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

  it('drops non-enumerable own fields and runs no setter of the prototype', () => {
    let calls = 0;

    class Guarded {
      constructor() {
        Object.defineProperty(this, 'hidden', { value: 1, enumerable: false });
        Object.defineProperty(this, 'label', { value: 'x', enumerable: true });
      }

      set label(_value: string) {
        calls++;
      }
    }

    const view = frozenView(new Guarded()) as unknown as { hidden?: number; label: string };

    expect(view.hidden).toBeUndefined();
    expect(view.label).toBe('x');
    expect(calls).toBe(0);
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
    const view = frozenUser(user);

    if (!view) throw new Error('view');

    user.box.id = 'u2';
    user.box.email = 'eve@example.com';

    expect(view.id).toBe('u1');
    expect(view.email).toBe('ada@example.com');
    expect(Object.getOwnPropertyDescriptor(view, 'id')).toMatchObject({ writable: false });
    expect(view).toBeInstanceOf(BoxUser);
  });

  it('refuses a user whose id is not a string', () => {
    expect(frozenUser({ id: 42, email: 'ada@example.com' } as never)).toBeNull();
  });
});
