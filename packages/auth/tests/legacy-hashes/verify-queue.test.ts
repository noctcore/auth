// The queue under migratingHasher's bound on verifies, and the password check
// that takes a place in it.
import { describe, expect, it } from 'vitest';

import { VerifyQueue } from '../../src/legacy-hashes/verify-queue';
import { admitPasswordVerify } from '../../src/password/verify';
import { plainHasher } from '../../src/testing';

describe('VerifyQueue: a place', () => {
  const limits = { active: 1, queued: 1, perHash: 1 };

  it('runs once, and refuses a second run or a cancel after it', async () => {
    const queue = new VerifyQueue(limits);
    const place = queue.admit('a');

    expect(place).not.toBeNull();
    expect(await place?.run(() => Promise.resolve(7))).toBe(7);
    await expect(place?.run(() => Promise.resolve(8))).rejects.toThrow('already used');

    // A used place is not given back twice: the stored hash is free again exactly once.
    place?.cancel();
    expect(queue.admit('a')).not.toBeNull();
    expect(queue.admit('a')).toBeNull();
  });

  it('counts a place back once when it is cancelled twice', () => {
    const queue = new VerifyQueue(limits);
    const place = queue.admit('a');

    place?.cancel();
    place?.cancel();

    expect(queue.admit('b')).not.toBeNull();
    expect(queue.admit('c')).not.toBeNull();
    expect(queue.admit('d')).toBeNull();
  });
});

describe('admitPasswordVerify: a hasher that cannot be trusted with the bound', () => {
  const policy = { minLength: 1, maxLength: 128 } as never;

  it('takes a hasher whose admit throws, or answers with no place object, as unbounded', () => {
    const throwing = {
      ...plainHasher(),
      admit: () => {
        throw new Error('no');
      },
    };

    const odd = { ...plainHasher(), admit: () => ({}) as never };

    expect(admitPasswordVerify(throwing, policy, 'hash', 'pw')).toBeUndefined();
    expect(admitPasswordVerify(odd, policy, 'hash', 'pw')).toBeUndefined();
  });

  it('takes no place for an oversized input, which goes to the dummy hash', () => {
    const hasher = { ...plainHasher(), admit: () => null };

    expect(admitPasswordVerify(hasher, policy, 'hash', 'x'.repeat(200))).toBeUndefined();
    expect(admitPasswordVerify(hasher, policy, 'hash', 'pw')).toBeNull();
  });

  it('tells the hasher when the sign-in is trusted', () => {
    const seen: unknown[] = [];

    const hasher = {
      ...plainHasher(),
      admit: (_hash: string, options?: unknown) => (seen.push(options), null),
    };

    expect(admitPasswordVerify(hasher, policy, 'hash', 'pw')).toBeNull();
    expect(admitPasswordVerify(hasher, policy, 'hash', 'pw', true)).toBeNull();
    expect(seen).toStrictEqual([{ trusted: false }, { trusted: true }]);
  });
});
