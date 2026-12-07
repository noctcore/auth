import { describe, expect, it } from 'vitest';

import { deepFreeze, frozenCopy } from '../../src/shared/frozen';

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
