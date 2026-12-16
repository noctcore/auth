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
import { hmacPepperVerifier } from '../../src/legacy-hashes';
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
    ['maxConcurrentVerifies 0', { current: plainHasher(), legacy, maxConcurrentVerifies: 0 }],
    ['maxQueuedVerifies as text', { current: plainHasher(), legacy, maxQueuedVerifies: '32' }],
    ['maxVerifiesPerAccount NaN', { current: plainHasher(), legacy, maxVerifiesPerAccount: NaN }],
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

/** A legacy format whose verifies wait until the test lets them finish. */
function heldVerifier() {
  const waiting: Array<() => void> = [];
  const started: string[] = [];
  let running = 0;
  let peak = 0;

  const verifier: LegacyHashVerifier = {
    name: 'held',
    recognises: (hash) => hash.startsWith('held$'),
    async verify(hash, password) {
      started.push(hash);
      running += 1;
      peak = Math.max(peak, running);
      await new Promise<void>((resolve) => waiting.push(resolve));
      running -= 1;

      return password === 'right';
    },
  };

  /** Lets the verifies started so far finish, and the ones they hand slots to start. */
  const finishAll = async () => {
    // Each round first lets the sign-ins under way reach their verify.
    for (let round = 0; round < 200; round++) {
      await settled();

      if (waiting.length === 0) return;

      waiting.splice(0).forEach((resolve) => resolve());
    }
  };

  return { verifier, started, finishAll, peak: () => peak, running: () => running };
}

describe('migratingHasher: the bound on legacy verifies', () => {
  it('runs at most maxConcurrentVerifies legacy verifies at once, and each still answers', async () => {
    const held = heldVerifier();

    const hasher = migratingHasher({
      current: plainHasher(),
      legacy: [held.verifier],
      maxConcurrentVerifies: 3,
    });

    const answers = Array.from({ length: 12 }, (_, i) =>
      hasher.verify(`held$${i}`, i % 2 ? 'right' : 'wrong'),
    );

    await settled();
    expect(held.running()).toBe(3);

    await held.finishAll();

    expect(await Promise.all(answers)).toStrictEqual(
      Array.from({ length: 12 }, (_, i) => i % 2 === 1),
    );

    expect(held.peak()).toBe(3);
  });

  it('runs two at once by default', async () => {
    const held = heldVerifier();
    const hasher = migratingHasher({ current: plainHasher(), legacy: [held.verifier] });
    const answers = Array.from({ length: 6 }, (_, i) => hasher.verify(`held$${i}`, 'right'));

    await settled();
    expect(held.running()).toBe(2);
    await held.finishAll();
    await Promise.all(answers);
    expect(held.peak()).toBe(2);
  });

  it('never holds or admits the current format, or a value nothing reads', async () => {
    const held = heldVerifier();
    const current = plainHasher();
    const hasher = migratingHasher({ current, legacy: [held.verifier], maxConcurrentVerifies: 1 });
    const blocking = hasher.verify('held$a', 'right');

    await settled();

    // The one slot is taken, yet the current format verifies at once.
    expect(await hasher.verify(await current.hash('pw'), 'pw')).toBe(true);
    expect(await hasher.verify('garbage', 'pw')).toBe(false);
    expect(hasher.admit?.(await current.hash('pw'))).toBeUndefined();
    expect(hasher.admit?.('garbage')).toBeUndefined();

    await held.finishAll();
    expect(await blocking).toBe(true);
  });

  it('admits up to maxVerifiesPerAccount per stored hash and maxQueuedVerifies waiting, then null', async () => {
    const held = heldVerifier();

    const hasher = migratingHasher({
      current: plainHasher(),
      legacy: [held.verifier],
      maxConcurrentVerifies: 1,
      maxQueuedVerifies: 2,
      maxVerifiesPerAccount: 2,
    });

    const admit = (hash: string) => hasher.admit?.(hash);
    const a1 = admit('held$a');
    const a2 = admit('held$a');

    expect(a1).toBeTruthy();
    expect(a2).toBeTruthy();
    // A third for the same account: no place, before any verify started.
    expect(admit('held$a')).toBeNull();

    const b1 = admit('held$b');

    expect(b1).toBeTruthy();
    // Three held in all: the one slot and two waiting.
    expect(admit('held$c')).toBeNull();

    // A place given back unused makes room again; cancelling twice gives back one.
    b1?.cancel();
    b1?.cancel();

    const c1 = admit('held$c');

    expect(c1).toBeTruthy();
    expect(admit('held$d')).toBeNull();

    const answers = [a1, a2, c1].map((place) => place?.verify('right') ?? Promise.resolve(false));

    await held.finishAll();
    expect(await Promise.all(answers)).toStrictEqual([true, true, true]);

    // Every place is back once its verify answered.
    for (const hash of ['held$a', 'held$a', 'held$b']) expect(admit(hash)).toBeTruthy();
  });

  it('serves the waiting lines in turn, so a flood on one account does not delay another', async () => {
    const held = heldVerifier();

    const hasher = migratingHasher({
      current: plainHasher(),
      legacy: [held.verifier],
      maxConcurrentVerifies: 1,
    });

    const flood = Array.from({ length: 8 }, () => hasher.verify('held$flooded', 'wrong'));
    const other = hasher.verify('held$other', 'right');

    await held.finishAll();
    await Promise.all(flood);
    expect(await other).toBe(true);

    // The other account ran right after the first flooded verify, not after all eight.
    expect(held.started.indexOf('held$other')).toBe(2);
  });

  it('lets a verify that runs natively skip the bound, and admits it no place', async () => {
    const held = heldVerifier();
    // The same format, but its work is native: it never takes a place.
    const native: LegacyHashVerifier = { ...held.verifier, runsOnJavaScript: () => false };

    const hasher = migratingHasher({
      current: plainHasher(),
      legacy: [native],
      maxConcurrentVerifies: 1,
    });

    const answers = Array.from({ length: 12 }, (_, i) => hasher.verify(`held$${i}`, 'right'));

    await settled();
    // All twelve run at once, though one place is the bound.
    expect(held.running()).toBe(12);
    expect(hasher.admit?.('held$a')).toBeUndefined();

    await held.finishAll();
    expect(await Promise.all(answers)).toStrictEqual(Array.from({ length: 12 }, () => true));
  });

  it('holds a verifier that does not say whether it computes on the JavaScript thread', async () => {
    const held = heldVerifier();

    const hasher = migratingHasher({
      current: plainHasher(),
      legacy: [held.verifier],
      maxConcurrentVerifies: 1,
    });

    const answers = Array.from({ length: 4 }, (_, i) => hasher.verify(`held$${i}`, 'right'));

    await settled();
    expect(held.running()).toBe(1);
    expect(hasher.admit?.('held$a')).toBeTruthy();
    await held.finishAll();
    await Promise.all(answers);
  });

  it('gives a native verifier the bound for a part it finds it must compute in JavaScript', async () => {
    const waiting: Array<() => void> = [];
    let running = 0;
    let peak = 0;

    // Native at first, then a fallback to JavaScript for every verify, as scrypt does when node:crypto fails.
    const fallback: LegacyHashVerifier = {
      name: 'fallback',
      recognises: (hash) => hash.startsWith('fb$'),
      runsOnJavaScript: () => false,
      async verify(_hash, _password, bound) {
        return (
          bound?.(async () => {
            running += 1;
            peak = Math.max(peak, running);
            await new Promise<void>((resolve) => waiting.push(resolve));
            running -= 1;

            return true;
          }) ?? false
        );
      },
    };

    const hasher = migratingHasher({
      current: plainHasher(),
      legacy: [fallback],
      maxConcurrentVerifies: 2,
    });

    const answers = Array.from({ length: 6 }, (_, i) => hasher.verify(`fb$${i}`, 'x'));

    for (let round = 0; round < 50 && answers.length; round++) {
      await settled();
      waiting.splice(0).forEach((resolve) => resolve());
    }

    expect(await Promise.all(answers)).toStrictEqual(Array.from({ length: 6 }, () => true));
    expect(peak).toBe(2);
  });

  it('never refuses a native verifier that falls back to JavaScript, and its places count against admit', async () => {
    const waiting: Array<() => void> = [];

    const fallback: LegacyHashVerifier = {
      name: 'fallback',
      recognises: (hash) => hash.startsWith('fb$'),
      runsOnJavaScript: () => false,
      async verify(_hash, _password, bound) {
        return (
          bound?.(async () => {
            await new Promise<void>((resolve) => waiting.push(resolve));

            return true;
          }) ?? false
        );
      },
    };

    const held = heldVerifier();

    const hasher = migratingHasher({
      current: plainHasher(),
      legacy: [fallback, held.verifier],
      maxConcurrentVerifies: 1,
      maxQueuedVerifies: 2,
      maxVerifiesPerAccount: 1,
    });

    // Past maxQueuedVerifies and maxVerifiesPerAccount: none of them is refused, and none is given a place by `admit`.
    expect(hasher.admit?.('fb$a')).toBeUndefined();

    const answers = Array.from({ length: 6 }, () => hasher.verify('fb$a', 'x'));

    await settled();
    // The fallback holds places, so another imported sign-in is refused until the line drains.
    expect(hasher.admit?.('held$other')).toBeNull();

    for (let round = 0; round < 50 && waiting.length; round++) {
      waiting.splice(0).forEach((resolve) => resolve());
      await settled();
    }

    expect(await Promise.all(answers)).toStrictEqual(Array.from({ length: 6 }, () => true));
    expect(hasher.admit?.('held$other')).toBeTruthy();
  });

  it('says which of the shipped verifiers compute on the JavaScript thread', () => {
    const sample = 'x';

    expect(bcryptVerifier().runsOnJavaScript?.(sample)).toBe(true);
    expect(pbkdf2Verifier().runsOnJavaScript?.(sample)).toBe(false);

    // Native scrypt where the runtime has one (Node, Bun, Deno), JavaScript where there is none.
    const native = typeof process.getBuiltinModule?.('node:crypto') === 'object';

    expect(scryptVerifier().runsOnJavaScript?.(sample)).toBe(!native);

    const pepper = (inner: LegacyHashVerifier) =>
      hmacPepperVerifier({ hash: 'SHA-256', encoding: 'hex', key: 'pepper', inner });

    expect(pepper(bcryptVerifier()).runsOnJavaScript?.(sample)).toBe(true);
    expect(pepper(pbkdf2Verifier()).runsOnJavaScript?.(sample)).toBe(false);
  });

  it('takes a verifier whose runsOnJavaScript throws as computing in JavaScript, and a throwing verify as a refusal', async () => {
    const verifier: LegacyHashVerifier = {
      name: 'odd',
      recognises: (hash) => hash.startsWith('odd$'),
      runsOnJavaScript: () => {
        throw new Error('no');
      },
      verify: () => Promise.reject(new Error('boom')),
    };

    const hasher = migratingHasher({ current: plainHasher(), legacy: [verifier] });
    const place = hasher.admit?.('odd$a');

    expect(place).toBeTruthy();
    expect(await place?.verify('pw')).toBe(false);
    expect(await hasher.verify('odd$a', 'pw')).toBe(false);
  });

  it('hands a verifier that computes in JavaScript a bound that only runs its work', async () => {
    const verifier: LegacyHashVerifier = {
      name: 'js',
      recognises: (hash) => hash.startsWith('js$'),
      runsOnJavaScript: () => true,
      verify: (_hash, _password, bound) =>
        bound?.(() => Promise.resolve(true)) ?? Promise.resolve(false),
    };

    const hasher = migratingHasher({ current: plainHasher(), legacy: [verifier] });

    expect(await hasher.verify('js$a', 'pw')).toBe(true);
    expect(await hasher.admit?.('js$b')?.verify('pw')).toBe(true);
  });

  it('gives a trusted sign-in a small reserve of places beyond the bounds, itself bounded', async () => {
    const held = heldVerifier();

    const hasher = migratingHasher({
      current: plainHasher(),
      legacy: [held.verifier],
      maxConcurrentVerifies: 1,
      maxQueuedVerifies: 1,
      maxVerifiesPerAccount: 1,
    });

    expect(hasher.admit?.('held$a')).toBeTruthy();
    // The account's one place is held: refused, but a trusted sign-in gets the one more.
    expect(hasher.admit?.('held$a')).toBeNull();
    expect(hasher.admit?.('held$a', { trusted: false })).toBeNull();
    expect(hasher.admit?.('held$a', { trusted: true })).toBeTruthy();
    expect(hasher.admit?.('held$a', { trusted: true })).toBeNull();

    // One reserve place per stored hash, four in all: `a` holds one, three more hashes may take theirs.
    const others = ['b', 'c', 'd', 'e'].map((id) =>
      hasher.admit?.(`held$${id}`, { trusted: true }),
    );

    expect(others.filter(Boolean)).toHaveLength(3);
    expect(others[3]).toBeNull();
    expect(hasher.admit?.('held$f', { trusted: true })).toBeNull();

    // A reserve place given back lets the next trusted sign-in take one, for its hash or another.
    others[0]?.cancel();
    expect(hasher.admit?.('held$e', { trusted: true })).toBeTruthy();
    expect(hasher.admit?.('held$b', { trusted: true })).toBeNull();
  });

  it('hands the logger to current and to every legacy verifier, and survives one that throws', () => {
    const seen: string[] = [];
    const logger = { warn: vi.fn(), error: vi.fn() };
    const take = (name: string) => () => void seen.push(name);

    const hasher = migratingHasher({
      current: { ...plainHasher(), useLogger: take('current') },
      legacy: [
        {
          ...bcryptVerifier(),
          useLogger: () => {
            throw new Error('no');
          },
        },
        { ...scryptVerifier(), useLogger: take('scrypt') },
      ],
    });

    hasher.useLogger?.(logger);
    expect(seen).toStrictEqual(['current', 'scrypt']);
  });
});

describe('migratingHasher: through sign-in', () => {
  it('gets the app logger from createAuth, and a hasher that refuses it still signs in', async () => {
    const taken: unknown[] = [];
    const logger = { warn: vi.fn(), error: vi.fn() };
    const hasher = migratingHasher({ current: plainHasher(), legacy });

    setup({
      logger,
      password: { hasher: { ...hasher, useLogger: (l) => void taken.push(l) }, breachCheck: false },
    });

    expect(taken).toStrictEqual([logger]);

    const refusing = {
      ...hasher,
      useLogger: () => {
        throw new Error('no logger here');
      },
    };

    const env = setup({ logger, password: { hasher: refusing, breachCheck: false } });

    expect(logger.error).toHaveBeenCalledWith('The password hasher refused the logger', {
      error: 'Error',
    });

    await env.stores.users.create({
      email: 'p@example.com' as never,
      passwordHash: pbkdf2Vector.hash,
    });

    await settled();

    const login = await env.auth.login({
      email: 'p@example.com',
      password: pbkdf2Vector.password,
      meta: meta(),
    });

    expect(login.ok).toBe(true);
  });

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
