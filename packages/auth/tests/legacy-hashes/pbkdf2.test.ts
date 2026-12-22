// The PBKDF2 verifier: RFC 7914's PBKDF2-HMAC-SHA256 vectors (and SHA-512 from
// hashlib) through Web Crypto and the JavaScript loop scrypt uses, known
// answers in passlib, PHC and Django encodings, strict format detection, and
// a refusal (not a JavaScript loop) where Web Crypto refuses the count.
import { afterEach, describe, expect, it, vi } from 'vitest';

import { pbkdf2Verifier } from '../../src/legacy-hashes';
import { encodeLowerHex, utf8 } from '../../src/legacy-hashes/encoding';
import { pbkdf2, pbkdf2Sync } from '../../src/legacy-hashes/pbkdf2-core';
import { AuthConfigError } from '../../src/shared/errors';
import { plainHasher } from '../../src/testing';
import { meta, setup } from '../flows/setup';
import { PBKDF2, PBKDF2_RAW } from './vectors';

const verifier = pbkdf2Verifier();

type V = (typeof PBKDF2)[number];
const [passlib, , phc, , djangoVector] = PBKDF2 as [V, V, V, V, V];

afterEach(() => vi.restoreAllMocks());

describe('PBKDF2: RFC 7914 section 11 and hashlib', () => {
  it.each(PBKDF2_RAW)('derives $digest, $iterations iterations, through Web Crypto', async (v) => {
    const key = await pbkdf2(v.digest, utf8(v.password), utf8(v.salt), v.iterations, 64);

    expect(encodeLowerHex(key)).toBe(v.key);
  });

  // The loop is slow (SHA-512 on BigInt on some engines), so it gets the
  // vectors with few iterations; scrypt only ever runs it once.
  it.each(PBKDF2_RAW.filter((v) => v.iterations <= 2))(
    'derives $digest, $iterations iterations, in JavaScript',
    (v) => {
      const key = pbkdf2Sync(v.digest, utf8(v.password), utf8(v.salt), v.iterations, 64);

      expect(encodeLowerHex(key)).toBe(v.key);
    },
  );

  it('rejects when Web Crypto refuses, instead of running the count in JavaScript', async () => {
    const [vector] = PBKDF2_RAW as unknown as [(typeof PBKDF2_RAW)[number]];

    vi.spyOn(globalThis.crypto.subtle, 'deriveBits').mockRejectedValue(
      new DOMException('iteration counts above 100000 are not supported', 'NotSupportedError'),
    );

    await expect(
      pbkdf2(vector.digest, utf8(vector.password), utf8(vector.salt), 1, 64),
    ).rejects.toThrow('not supported');
  });

  it('derives keys that are not a whole number of blocks', async () => {
    const full = pbkdf2Sync('SHA-256', utf8('pw'), utf8('salt'), 2, 64);

    expect(pbkdf2Sync('SHA-256', utf8('pw'), utf8('salt'), 2, 40)).toEqual(full.subarray(0, 40));
    expect(await pbkdf2('SHA-256', utf8('pw'), utf8('salt'), 2, 40)).toEqual(full.subarray(0, 40));
  });
});

describe('pbkdf2Verifier: known answers', () => {
  it.each(PBKDF2)('verifies $hash ($source)', async ({ hash, password }) => {
    expect(verifier.recognises(hash)).toBe(true);
    expect(await verifier.verify(hash, password)).toBe(true);
    expect(await verifier.verify(hash, `${password}!`)).toBe(false);
  });
});

describe('pbkdf2Verifier: a count the runtime refuses', () => {
  it('refuses the right password, without a throw, where Web Crypto refuses the count', async () => {
    // As Cloudflare's deployed Workers do above 100,000 iterations.
    vi.spyOn(globalThis.crypto.subtle, 'deriveBits').mockRejectedValue(
      new DOMException('iteration counts above 100000 are not supported', 'NotSupportedError'),
    );

    expect(verifier.recognises(djangoVector.hash)).toBe(true);
    expect(await verifier.verify(djangoVector.hash, djangoVector.password)).toBe(false);
  });
});

describe('pbkdf2Verifier: telling the operator about a count the runtime refuses', () => {
  // The once-per-module-instance flag lives in the module: each test takes a fresh copy.
  async function fresh() {
    vi.resetModules();

    return import('../../src/legacy-hashes');
  }

  const refuse = () =>
    vi
      .spyOn(globalThis.crypto.subtle, 'deriveBits')
      .mockRejectedValue(
        new DOMException('iteration counts above 100000 are not supported', 'NotSupportedError'),
      );

  const logger = () => ({ warn: vi.fn(), error: vi.fn() });

  it('logs the first refusal of a module instance once, with the digest and the count only', async () => {
    const { pbkdf2Verifier: make } = await fresh();
    const log = logger();
    const [first, second] = [make(), make()];

    first.useLogger?.(log);
    second.useLogger?.(log);
    refuse();

    expect(await first.verify(djangoVector.hash, djangoVector.password)).toBe(false);
    expect(await first.verify(djangoVector.hash, djangoVector.password)).toBe(false);
    expect(await second.verify(djangoVector.hash, djangoVector.password)).toBe(false);

    expect(log.warn).toHaveBeenCalledTimes(1);

    expect(log.warn).toHaveBeenCalledWith(expect.stringContaining('maxIterations'), {
      digest: 'SHA-256',
      iterations: 1000,
      error: expect.any(String) as unknown,
    });

    const line = JSON.stringify(log.warn.mock.calls);
    const [, , salt, key] = djangoVector.hash.split('$') as [string, string, string, string];

    for (const secret of [djangoVector.password, djangoVector.hash, salt, key])
      expect(line).not.toContain(secret);
  });

  it('reaches the app logger from createAuth through migratingHasher, with no user id', async () => {
    const { migratingHasher: migrating, pbkdf2Verifier: make, hmacPepperVerifier } = await fresh();
    const log = logger();

    const env = setup({
      logger: log,
      password: {
        hasher: migrating({
          current: plainHasher(),
          // Behind a pepper too: the wrapper hands the logger on.
          legacy: [
            hmacPepperVerifier({ hash: 'SHA-256', encoding: 'hex', key: 'pepper', inner: make() }),
            make(),
          ],
        }),
        breachCheck: false,
      },
    });

    const user = await env.stores.users.create({
      email: 'django@example.com' as never,
      passwordHash: djangoVector.hash,
    });

    if (!user) throw new Error('not created');

    refuse();

    const login = await env.auth.login({
      email: 'django@example.com',
      password: djangoVector.password,
      meta: meta(),
    });

    expect(!login.ok && login.code).toBe('invalid_credentials');
    expect(log.warn).toHaveBeenCalledTimes(1);
    expect(log.warn.mock.calls[0]?.[0]).toContain('PBKDF2');
    expect(JSON.stringify(log.warn.mock.calls)).not.toContain(user.id);
  });

  it('does not spend its one line on the default silent logger of createAuth', async () => {
    const { migratingHasher: migrating, pbkdf2Verifier: make } = await fresh();
    const verifier = make();

    // No `logger` in the config: createAuth would use its silent one, which drops the line.
    const env = setup({
      password: {
        hasher: migrating({ current: plainHasher(), legacy: [verifier] }),
        breachCheck: false,
      },
    });

    await env.stores.users.create({
      email: 'django@example.com' as never,
      passwordHash: djangoVector.hash,
    });

    refuse();

    const login = await env.auth.login({
      email: 'django@example.com',
      password: djangoVector.password,
      meta: meta(),
    });

    expect(!login.ok && login.code).toBe('invalid_credentials');

    // A real logger given later still gets the first line.
    const log = logger();

    verifier.useLogger?.(log);
    expect(await verifier.verify(djangoVector.hash, djangoVector.password)).toBe(false);
    expect(log.warn).toHaveBeenCalledTimes(1);
  });

  it('logs nothing without a logger, and a logger that throws leaves the refusal a refusal', async () => {
    const { pbkdf2Verifier: make } = await fresh();
    const silent = make();

    refuse();
    expect(await silent.verify(djangoVector.hash, djangoVector.password)).toBe(false);

    const throwing = make();

    throwing.useLogger?.({
      warn: () => {
        throw new Error('log sink down');
      },
      error: () => undefined,
    });

    expect(await throwing.verify(djangoVector.hash, djangoVector.password)).toBe(false);
  });

  it('leaves no unhandled rejection when the logger rejects', async () => {
    const unhandled = vi.fn();
    const { pbkdf2Verifier: make } = await fresh();
    const rejecting = make();
    let warned = 0;

    rejecting.useLogger?.({
      // Typed to return nothing, but an async logger type-checks too.
      warn: (() => {
        warned += 1;

        return Promise.reject(new Error('log sink down'));
      }) as () => void,
      error: () => undefined,
    });

    refuse();
    process.on('unhandledRejection', unhandled);

    try {
      expect(await rejecting.verify(djangoVector.hash, djangoVector.password)).toBe(false);
      await new Promise((resolve) => setTimeout(resolve, 0));
    } finally {
      process.off('unhandledRejection', unhandled);
    }

    expect(warned).toBe(1);
    expect(unhandled).not.toHaveBeenCalled();
  });

  it('logs nothing while Web Crypto runs the count', async () => {
    const { pbkdf2Verifier: make } = await fresh();
    const log = logger();
    const verifier = make();

    verifier.useLogger?.(log);
    expect(await verifier.verify(djangoVector.hash, djangoVector.password)).toBe(true);
    expect(await verifier.verify(djangoVector.hash, 'a wrong password')).toBe(false);
    expect(log.warn).not.toHaveBeenCalled();
  });
});

describe('pbkdf2Verifier: strict format', () => {
  const parts = (hash: string) => hash.split('$');

  const swap = (hash: string, at: number, value: string) =>
    parts(hash)
      .map((part, i) => (i === at ? value : part))
      .join('$');

  it.each([
    ['empty', ''],
    ['SHA-1', swap(passlib.hash, 1, 'pbkdf2')],
    ['an unknown digest', swap(passlib.hash, 1, 'pbkdf2-sha384')],
    ['zero rounds', swap(passlib.hash, 2, '0')],
    ['a leading zero', swap(passlib.hash, 2, '01000')],
    ['rounds above the default bound', swap(passlib.hash, 2, '5000001')],
    ['passlib with a standard base64 +', swap(passlib.hash, 3, 'kxKCsDaG0JpTihECYEwp+Q')],
    ['PHC with an adapted base64 .', swap(phc.hash, 3, 'Pf8B2yViRlWKJaq9idMld.')],
    ['PHC with i= and nothing', swap(phc.hash, 2, 'i=')],
    ['a 4-byte salt', swap(passlib.hash, 3, 'AAAAAA')],
    ['an 8-byte key', swap(passlib.hash, 4, 'AAAAAAAAAAA')],
    ['unused bits set in the key', `${passlib.hash.slice(0, -1)}J`],
    ['padding on passlib', `${passlib.hash}=`],
    ['Django without padding', djangoVector.hash.replace(/=$/u, '')],
    ['Django with a short key', swap(djangoVector.hash, 3, 'AAAAAAAAAAAAAAAAAAAAAA==')],
    ['Django with a dot in the salt', swap(djangoVector.hash, 2, 'salt.salt')],
    ['Django with rounds 0', swap(djangoVector.hash, 1, '0')],
    ['Django sha1', djangoVector.hash.replace('pbkdf2_sha256', 'pbkdf2_sha1')],
  ])('does not recognise %s, and refuses it', async (_, hash) => {
    expect(verifier.recognises(hash)).toBe(false);
    expect(await verifier.verify(hash, 'correct horse')).toBe(false);
  });

  it('refuses values that are not strings, without throwing', async () => {
    for (const value of [null, undefined, 42, {}]) {
      expect(verifier.recognises(value as never)).toBe(false);
      expect(await verifier.verify(value as never, 'x')).toBe(false);
    }

    expect(await verifier.verify(passlib.hash, null as never)).toBe(false);
  });
});

describe('pbkdf2Verifier: options', () => {
  it('bounds the iteration count by maxIterations', () => {
    expect(pbkdf2Verifier({ maxIterations: 999 }).recognises(passlib.hash)).toBe(false);
    expect(pbkdf2Verifier({ maxIterations: 1000 }).recognises(passlib.hash)).toBe(true);
    expect(pbkdf2Verifier(null).recognises(passlib.hash)).toBe(true);
  });

  it.each([0, -1, 1.5, Number.NaN, '1000'])('refuses maxIterations %s', (maxIterations) => {
    expect(() => pbkdf2Verifier({ maxIterations: maxIterations as number })).toThrow(
      AuthConfigError,
    );
  });
});
