// migratingHasher: which verifier reads a stored value, the rehash it asks
// for, the dummy work for a value nothing reads, its startup checks, and a
// sign-in that turns an imported hash into the current format. The attacks
// (72-byte bcrypt, timing, malformed rows, a failed rehash write, the event
// loop) are A210.
import { describe, expect, it, vi } from 'vitest';

import {
  bcryptVerifier,
  type LegacyHashVerifier,
  migratingHasher,
  pbkdf2Verifier,
  scryptVerifier,
} from '../../src/legacy-hashes';
import { dummyHashFor } from '../../src/password/hasher';
import { AuthConfigError } from '../../src/shared/errors';
import { plainHasher } from '../../src/testing';
import { meta, settled, setup } from '../flows/setup';
import { BCRYPT, PBKDF2, SCRYPT } from './vectors';

const [bcryptVector] = BCRYPT as [(typeof BCRYPT)[number]];
const [pbkdf2Vector] = PBKDF2 as [(typeof PBKDF2)[number]];
const [scryptVector] = SCRYPT as [(typeof SCRYPT)[number]];

function counting() {
  const base = plainHasher();
  const verified: string[] = [];

  const current = {
    ...base,
    verify: (hash: string, password: string) => (verified.push(hash), base.verify(hash, password)),
  };

  return { current, verified };
}

const legacy = [bcryptVerifier(), scryptVerifier(), pbkdf2Verifier()];

describe('migratingHasher: routing', () => {
  it('verifies each format with the verifier that reads it', async () => {
    const hasher = migratingHasher({ current: plainHasher(), legacy });

    for (const { hash, password } of [bcryptVector, pbkdf2Vector, scryptVector]) {
      expect(hasher.recognises(hash)).toBe(true);
      expect(await hasher.verify(hash, password)).toBe(true);
      expect(await hasher.verify(hash, 'wrong')).toBe(false);
      expect(hasher.needsRehash(hash)).toBe(true);
    }
  });

  it('hashes with current only, and leaves its own hashes to it', async () => {
    const { current, verified } = counting();
    const hasher = migratingHasher({ current, legacy });
    const own = await hasher.hash('pw');

    expect(own).toBe(await current.hash('pw'));
    expect(hasher.recognises(own)).toBe(true);
    expect(await hasher.verify(own, 'pw')).toBe(true);
    expect(verified).toStrictEqual([own]);
    expect(hasher.needsRehash(own)).toBe(false);
    // An older version of the current format still verifies and is upgraded.
    expect(hasher.needsRehash(await plainHasher(0).hash('pw'))).toBe(true);
  });

  it('asks the verifiers in order and stops at the first that recognises', async () => {
    const calls: string[] = [];

    const fake = (name: string, recognises: boolean): LegacyHashVerifier => ({
      name,
      recognises: () => (calls.push(`${name}.recognises`), recognises),
      verify: async () => (calls.push(`${name}.verify`), true),
    });

    const hasher = migratingHasher({
      current: plainHasher(),
      legacy: [fake('a', false), fake('b', true), fake('c', true)],
    });

    expect(await hasher.verify('legacy', 'pw')).toBe(true);
    expect(calls).toStrictEqual(['a.recognises', 'b.recognises', 'b.verify']);
  });

  it('refuses a value nothing recognises after one current verify against its dummy hash', async () => {
    const { current, verified } = counting();
    const hasher = migratingHasher({ current, legacy });
    const dummy = await dummyHashFor(hasher);

    for (const stored of ['', 'garbage', '$2b$05$short', '$argon2id$v=19$m=1,t=1,p=1$x$y']) {
      verified.length = 0;
      expect(hasher.recognises(stored)).toBe(false);
      expect(await hasher.verify(stored, 'pw')).toBe(false);
      expect(verified).toStrictEqual([dummy]);
      expect(hasher.needsRehash(stored)).toBe(true);
    }
  });

  it('shares the dummy hash login uses, so the first unknown value costs no extra hash', async () => {
    const base = plainHasher();
    const hash = vi.fn((password: string) => base.hash(password));
    const hasher = migratingHasher({ current: { ...base, hash }, legacy });

    // Login's unknown-address path, then an unreadable row: one hash between them.
    const dummy = await dummyHashFor(hasher);

    expect(await hasher.verify('garbage', 'pw')).toBe(false);
    expect(hash).toHaveBeenCalledTimes(1);
    expect(await dummyHashFor(hasher)).toBe(dummy);
  });

  it('takes a verifier that throws or answers oddly as a refusal', async () => {
    const throwing: LegacyHashVerifier = {
      name: 'throws',
      recognises: (hash) => {
        if (hash === 'boom') throw new Error('boom');

        return hash === 'reject';
      },
      verify: () => Promise.reject(new Error('rejected')),
    };

    const odd: LegacyHashVerifier = {
      name: 'odd',
      recognises: (hash) => (hash === 'odd' ? ('yes' as never) : false),
      verify: async () => 'yes' as never,
    };

    const { current, verified } = counting();
    const hasher = migratingHasher({ current, legacy: [throwing, odd] });

    expect(await hasher.verify('reject', 'pw')).toBe(false);
    expect(await hasher.verify('boom', 'pw')).toBe(false);
    expect(await hasher.verify('odd', 'pw')).toBe(false);
    // `boom` and `odd` are recognised by nothing: each pays the dummy verify.
    expect(verified).toHaveLength(2);
  });

  it('refuses a stored value that is not a string, without throwing', async () => {
    const hasher = migratingHasher({ current: plainHasher(), legacy });

    for (const value of [null, undefined, 42, {}]) {
      expect(hasher.recognises(value as never)).toBe(false);
      expect(await hasher.verify(value as never, 'pw')).toBe(false);
      expect(hasher.needsRehash(value as never)).toBe(true);
    }
  });

  it('refuses when the dummy verify fails, without throwing', async () => {
    const current = { ...plainHasher(), hash: () => Promise.reject(new Error('down')) };
    const hasher = migratingHasher({ current, legacy });

    expect(await hasher.verify('garbage', 'pw')).toBe(false);
  });
});

describe('migratingHasher: startup checks', () => {
  const withHole: unknown[] = [];

  withHole[1] = bcryptVerifier();
  const { recognises: _recognises, ...withoutRecognises } = plainHasher();

  it.each([
    ['no options', undefined],
    ['no current', { legacy }],
    ['a current without recognises', { current: withoutRecognises, legacy }],
    ['a current that is a string', { current: 'argon2id', legacy }],
    ['no legacy', { current: plainHasher() }],
    ['an empty legacy list', { current: plainHasher(), legacy: [] }],
    ['a legacy string', { current: plainHasher(), legacy: 'bcrypt' }],
    ['a legacy list with a hole', { current: plainHasher(), legacy: withHole }],
    ['a legacy entry that is not a verifier', { current: plainHasher(), legacy: [{ name: 'x' }] }],
    ['a legacy null', { current: plainHasher(), legacy: [null] }],
  ])('refuses %s', (_, options) => {
    expect(() => migratingHasher(options as never)).toThrow(AuthConfigError);
  });

  it('copies the legacy list, so changing it later changes nothing', async () => {
    const list = [bcryptVerifier()];
    const hasher = migratingHasher({ current: plainHasher(), legacy: list });

    list.length = 0;
    expect(await hasher.verify(bcryptVector.hash, bcryptVector.password)).toBe(true);
  });
});

describe('migratingHasher: through sign-in', () => {
  it('signs in with an imported hash and stores the current format once', async () => {
    const env = setup({
      password: { hasher: migratingHasher({ current: plainHasher(), legacy }), breachCheck: false },
    });

    const created = await env.stores.users.create({
      email: 'imported@example.com' as never,
      passwordHash: pbkdf2Vector.hash,
    });

    if (!created) throw new Error('not created');

    const login = () =>
      env.auth.login({
        email: 'imported@example.com',
        password: pbkdf2Vector.password,
        meta: meta(),
      });

    expect((await login()).ok).toBe(true);
    await settled();

    const stored = (await env.stores.users.findCredentialById(created.id))?.passwordHash;

    expect(stored).toBe(await plainHasher().hash(pbkdf2Vector.password));
    expect(env.audit.types().filter((type) => type === 'password.rehashed')).toHaveLength(1);

    const setPasswordHash = vi.spyOn(env.stores.users, 'setPasswordHash');

    expect((await login()).ok).toBe(true);
    expect(setPasswordHash).not.toHaveBeenCalled();
  });
});
