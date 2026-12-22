// The scrypt verifier: RFC 7914's vectors for the core, known answers in the
// PHC, Django and colon-hex encodings, strict format detection and options.
import { afterEach, describe, expect, it, vi } from 'vitest';

import { scryptVerifier } from '../../src/legacy-hashes';
import { encodeLowerHex, utf8 } from '../../src/legacy-hashes/encoding';
import {
  findNativeScrypt,
  nativeAcceptsScrypt,
  nativeWorks,
  type NativeScrypt,
  scrypt,
  scryptWith,
} from '../../src/legacy-hashes/scrypt-core';
import { AuthConfigError } from '../../src/shared/errors';
import { plainHasher } from '../../src/testing';
import { SCRYPT, SCRYPT_BETTER_AUTH, SCRYPT_RFC7914 } from './vectors';

const BETTER_AUTH = {
  cost: 16_384,
  blockSize: 16,
  parallelism: 1,
  keyLength: 64,
  salt: 'text',
  nfkc: true,
} as const;

const verifier = scryptVerifier();

const b64 = (n: number, fill: number) =>
  Buffer.alloc(n, fill).toString('base64').replace(/=+$/u, '');

const withColonHex = scryptVerifier({ colonHex: BETTER_AUTH });
const [phc, , django] = SCRYPT as [(typeof SCRYPT)[number], unknown, (typeof SCRYPT)[number]];

describe('scrypt: RFC 7914 section 12', () => {
  it.each(SCRYPT_RFC7914)('derives the key for "$password"', async (vector) => {
    const key = await scrypt(utf8(vector.password), utf8(vector.salt), vector, 64);

    expect(encodeLowerHex(key)).toBe(vector.key);
  });
});

describe('scrypt: the native path and the JavaScript fallback', () => {
  const [small] = SCRYPT_RFC7914 as unknown as [(typeof SCRYPT_RFC7914)[number]];
  const args = [utf8(small.password), utf8(small.salt), small, 64] as const;

  it('gives the same bytes through the native scrypt where the runtime has one', async () => {
    const native = findNativeScrypt();

    // workerd without nodejs_compat, or a browser, has none: the fallback is then the only path.
    expect(encodeLowerHex(await scryptWith(native, ...args))).toBe(small.key);
    expect(encodeLowerHex(await scryptWith(undefined, ...args))).toBe(small.key);
  });

  it('hands the event loop back between slices of the JavaScript fallback', async () => {
    // RFC 7914's third vector: N = 16384, r = 8, p = 1.
    const vector = SCRYPT_RFC7914.find((v) => v.cost === 16_384) as (typeof SCRYPT_RFC7914)[number];
    let ticks = 0;
    const ticker = setInterval(() => ticks++, 0);
    let key: Uint8Array;

    try {
      key = await scryptWith(undefined, utf8(vector.password), utf8(vector.salt), vector, 64);
    } finally {
      clearInterval(ticker);
    }

    // Timers ran while it computed (16 slices at r = 8), and the bytes are still scrypt's.
    expect(ticks).toBeGreaterThan(3);
    expect(encodeLowerHex(key)).toBe(vector.key);
  });

  it('falls back to JavaScript when the native scrypt fails', async () => {
    const failing: NativeScrypt = (_p, _s, _l, _o, done) =>
      done(new Error('memory limit exceeded'), new Uint8Array());

    expect(encodeLowerHex(await scryptWith(failing, ...args))).toBe(small.key);
  });

  it('asks `bound` for a place only for the JavaScript it computes', async () => {
    const places: string[] = [];

    const bound = <T>(work: () => Promise<T>): Promise<T> => {
      places.push('place');

      return work();
    };

    const failing: NativeScrypt = (_p, _s, _l, _o, done) => done(new Error('no'), new Uint8Array());

    const working: NativeScrypt = (_p, _s, length, _o, done) =>
      done(null, new Uint8Array(length).fill(1));

    await scryptWith(working, ...args, bound);
    expect(places).toHaveLength(0);

    expect(encodeLowerHex(await scryptWith(failing, ...args, bound))).toBe(small.key);
    expect(encodeLowerHex(await scryptWith(undefined, ...args, bound))).toBe(small.key);
    expect(places).toHaveLength(2);
  });

  it('passes N, r, p and a memory bound with room for the parameters', async () => {
    const seen: unknown[] = [];

    const recording: NativeScrypt = (_p, _s, length, options, done) => (
      seen.push(options),
      done(null, new Uint8Array(length).fill(7))
    );

    expect(await scryptWith(recording, ...args)).toEqual(new Uint8Array(64).fill(7));
    expect(seen).toStrictEqual([{ N: 16, r: 1, p: 1, maxmem: 2 * 128 * 16 + 1024 * 1024 }]);
  });

  it.each([
    ['no process', {}],
    ['no getBuiltinModule', { process: {} }],
    [
      'a getBuiltinModule that throws',
      {
        process: {
          getBuiltinModule: () => {
            throw new Error('x');
          },
        },
      },
    ],
    ['a crypto module without scrypt', { process: { getBuiltinModule: () => ({}) } }],
    ['a scrypt that is not a function', { process: { getBuiltinModule: () => ({ scrypt: 1 }) } }],
  ])('finds no native scrypt with %s', (_, host) => {
    expect(findNativeScrypt(host)).toBeUndefined();
  });
});

describe('scryptVerifier: known answers', () => {
  it.each(SCRYPT)('verifies $hash ($source)', async ({ hash, password }) => {
    expect(verifier.recognises(hash)).toBe(true);
    expect(await verifier.verify(hash, password)).toBe(true);
    expect(await verifier.verify(hash, `${password}!`)).toBe(false);
  });

  // Better Auth's parameters cost 32 MiB and about a second of plain JavaScript
  // a verify, so each of its vectors is verified once; the wrong passwords and
  // the parsing are checked on the cheap colon-hex vector below.
  it.each(SCRYPT_BETTER_AUTH)('verifies the colon-hex $hash ($source)', async (vector) => {
    expect(verifier.recognises(vector.hash)).toBe(false);
    expect(withColonHex.recognises(vector.hash)).toBe(true);
    expect(await withColonHex.verify(vector.hash, vector.password)).toBe(true);
  });

  it('applies NFKC for colon hex only when asked to', async () => {
    const [, ligature] = SCRYPT_BETTER_AUTH as [unknown, (typeof SCRYPT_BETTER_AUTH)[number]];
    const plain = scryptVerifier({ colonHex: { ...BETTER_AUTH, nfkc: false } });

    // The flows hand over NFC, which keeps the ligature; NFKC is what was hashed.
    expect(await plain.verify(ligature.hash, ligature.password)).toBe(false);
  });

  it('reads a colon-hex salt as bytes when told to', async () => {
    const salt = utf8('0123456789abcdef');
    const key = await scrypt(utf8('pw'), salt, { cost: 16, blockSize: 1, parallelism: 1 }, 32);
    const stored = `${encodeLowerHex(salt)}:${encodeLowerHex(key)}`;
    const params = { cost: 16, blockSize: 1, parallelism: 1, keyLength: 32 } as const;

    expect(
      await scryptVerifier({ colonHex: { ...params, salt: 'bytes' } }).verify(stored, 'pw'),
    ).toBe(true);

    expect(
      await scryptVerifier({ colonHex: { ...params, salt: 'bytes' } }).verify(stored, 'pw!'),
    ).toBe(false);

    expect(
      await scryptVerifier({ colonHex: { ...params, salt: 'text' } }).verify(stored, 'pw'),
    ).toBe(false);
  });

  it('NFKC-normalises the password for colon hex when asked to', async () => {
    const salt = '00112233445566778899aabbccddeeff';

    const key = await scrypt(
      utf8('fix me 1'),
      utf8(salt),
      { cost: 16, blockSize: 1, parallelism: 1 },
      32,
    );

    const stored = `${salt}:${encodeLowerHex(key)}`;
    const params = { cost: 16, blockSize: 1, parallelism: 1, keyLength: 32, salt: 'text' } as const;

    expect(
      await scryptVerifier({ colonHex: { ...params, nfkc: true } }).verify(
        stored,
        '\uFB01x me \u2460',
      ),
    ).toBe(true);

    expect(await scryptVerifier({ colonHex: params }).verify(stored, '\uFB01x me \u2460')).toBe(
      false,
    );

    expect(await scryptVerifier({ colonHex: params }).verify(stored, 'fix me 1')).toBe(true);
  });
});

describe('scryptVerifier: strict format', () => {
  const phcParts = phc.hash.split('$');
  const djangoParts = django.hash.split('$');

  const swap = (parts: string[], at: number, value: string) =>
    parts.map((part, i) => (i === at ? value : part)).join('$');

  it.each([
    ['empty', ''],
    ['PHC without parameters', '$scrypt$$abc$def'],
    ['PHC with N instead of ln', swap(phcParts, 2, 'n=1024,r=8,p=1')],
    ['PHC with ln=0', swap(phcParts, 2, 'ln=0,r=8,p=1')],
    ['PHC with ln=31', swap(phcParts, 2, 'ln=31,r=8,p=1')],
    ['PHC with memory above the default bound', swap(phcParts, 2, 'ln=17,r=8,p=1')],
    ['PHC with p above the default bound', swap(phcParts, 2, 'ln=10,r=8,p=17')],
    ['PHC with a leading zero', swap(phcParts, 2, 'ln=010,r=8,p=1')],
    ['PHC with padding', `${phc.hash}=`],
    ['PHC with unused bits set in the key', `${phc.hash.slice(0, -1)}x`],
    ['PHC in adapted base64', (SCRYPT[1] as { hash: string }).hash.replace(/\+/gu, '.')],
    ['PHC with a 4-byte salt', swap(phcParts, 3, 'AAAAAA')],
    ['PHC with an 8-byte key', swap(phcParts, 4, 'AAAAAAAAAAA')],
    ['Django with N not a power of two', swap(djangoParts, 1, '1000')],
    ['Django with N 1', swap(djangoParts, 1, '1')],
    ['Django with a salt holding a dot', swap(djangoParts, 2, 'salt.salt')],
    ['Django with a 32-byte key', swap(djangoParts, 5, 'A'.repeat(43) + '=')],
    ['Django without padding', django.hash.replace(/==$/u, '')],
    ['Django with unused bits set in the key', django.hash.replace(/w==$/u, 'x==')],
    ['Django with r 0', swap(djangoParts, 3, '0')],
    ['colon hex without the option', (SCRYPT_BETTER_AUTH[0] as { hash: string }).hash],
  ])('does not recognise %s, and refuses it', async (_, hash) => {
    expect(verifier.recognises(hash)).toBe(false);
    expect(await verifier.verify(hash, 'correct horse')).toBe(false);
  });

  it.each([
    ['upper case hex', (SCRYPT_BETTER_AUTH[0] as { hash: string }).hash.toUpperCase()],
    ['a third part', `${(SCRYPT_BETTER_AUTH[0] as { hash: string }).hash}:00`],
    ['no colon', 'b8fdc94cd47a929bb1119b5ac07e1e19'],
    ['a short key', 'b8fdc94cd47a929bb1119b5ac07e1e19:c68c94a5'],
    ['an odd number of digits', 'b8fdc94cd47a929bb1119b5ac07e1e1:00'],
    ['a short salt', `b8fd:${'00'.repeat(64)}`],
  ])('does not recognise colon hex with %s', async (_, hash) => {
    expect(withColonHex.recognises(hash)).toBe(false);
    expect(await withColonHex.verify(hash, 'correct horse')).toBe(false);
  });

  it('refuses values that are not strings, without throwing', async () => {
    for (const value of [null, undefined, 42, {}]) {
      expect(verifier.recognises(value as never)).toBe(false);
      expect(await verifier.verify(value as never, 'x')).toBe(false);
    }

    expect(await verifier.verify(phc.hash, null as never)).toBe(false);
  });
});

describe('scryptVerifier: options', () => {
  it('reads more memory and parallelism when allowed', () => {
    const big = phc.hash.replace('ln=10,r=8,p=1', 'ln=17,r=8,p=17');

    expect(verifier.recognises(big)).toBe(false);

    expect(scryptVerifier({ maxMemoryBytes: 2 ** 27, maxParallelism: 17 }).recognises(big)).toBe(
      true,
    );
  });

  it.each([
    ['maxMemoryBytes 0', { maxMemoryBytes: 0 }],
    ['maxParallelism NaN', { maxParallelism: Number.NaN }],
    ['colonHex not an object', { colonHex: 'hex' }],
    ['colonHex without cost', { colonHex: { ...BETTER_AUTH, cost: undefined } }],
    ['colonHex with cost 1000', { colonHex: { ...BETTER_AUTH, cost: 1000 } }],
    ['colonHex over the memory bound', { colonHex: { ...BETTER_AUTH, cost: 2 ** 16 } }],
    ['colonHex with keyLength 8', { colonHex: { ...BETTER_AUTH, keyLength: 8 } }],
    ['colonHex with keyLength 129', { colonHex: { ...BETTER_AUTH, keyLength: 129 } }],
    ['colonHex with salt "hex"', { colonHex: { ...BETTER_AUTH, salt: 'hex' } }],
    ['colonHex with nfkc "yes"', { colonHex: { ...BETTER_AUTH, nfkc: 'yes' } }],
  ])('refuses %s', (_, options) => {
    expect(() => scryptVerifier(options as never)).toThrow(AuthConfigError);
  });

  // 2^32 + 1 and 2^32 + 2^31 read as powers of two through a 32-bit `&`.
  const roomy = { maxMemoryBytes: Number.MAX_SAFE_INTEGER };

  it.each([2 ** 32 + 1, 2 ** 32 + 2 ** 31])(
    'never reads a Django N of %s as a power of two, whatever the memory bound',
    (cost) => {
      const parts = django.hash.split('$');

      parts[1] = String(cost);
      parts[3] = '1';
      expect(scryptVerifier(roomy).recognises(parts.join('$'))).toBe(false);
    },
  );

  it.each([2 ** 32 + 1, 2 ** 32 + 2 ** 31, 2 ** 53 - 1])(
    'refuses colonHex.cost %s at startup, whatever the memory bound',
    (cost) => {
      expect(() =>
        scryptVerifier({ ...roomy, colonHex: { ...BETTER_AUTH, cost, blockSize: 1 } }),
      ).toThrow(AuthConfigError);
    },
  );

  it('still takes a large power of two for N when the memory bound allows it', () => {
    expect(() =>
      scryptVerifier({ ...roomy, colonHex: { ...BETTER_AUTH, cost: 2 ** 40, blockSize: 1 } }),
    ).not.toThrow();
  });

  it('takes null as no options', () => {
    expect(scryptVerifier(null).recognises(phc.hash)).toBe(true);
    expect(scryptVerifier({ colonHex: null as never }).recognises(phc.hash)).toBe(true);
  });
});

describe('scrypt: a native scrypt that fails at run time', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.resetModules();
  });

  // A fresh copy of the legacy-hashes modules, whose `node:crypto` scrypt is `scrypt`.
  async function freshWith(scrypt: NativeScrypt | undefined) {
    const real = process.getBuiltinModule.bind(process);

    vi.spyOn(process, 'getBuiltinModule').mockImplementation(((id: string) =>
      id === 'node:crypto' ? { scrypt } : real(id as 'node:crypto')) as typeof real);

    vi.resetModules();

    return import('../../src/legacy-hashes');
  }

  // A native scrypt that refuses every row (key of 32 bytes here) but still runs the canary (16 bytes).
  const refusing = () => {
    const calls: number[] = [];

    const native: NativeScrypt = (_p, _s, length, _o, done) => (
      calls.push(length),
      length === 16
        ? done(null, new Uint8Array(length))
        : done(new Error('cost exceeds maximum'), new Uint8Array())
    );

    return { native, calls };
  };

  // A native scrypt whose every call waits to be answered, in order of calls.
  type Call = { done: (fail: boolean) => void };

  const deferred = () => {
    const calls: Call[] = [];

    const native: NativeScrypt = (_p, _s, length, _o, done) =>
      calls.push({
        done: (fail) =>
          fail ? done(new Error('refused'), new Uint8Array()) : done(null, new Uint8Array(length)),
      });

    return { native, calls };
  };

  const answer = async (items: Call[], outcome: 'ok' | 'fail') => {
    items.forEach((item) => item.done(outcome === 'fail'));
    await new Promise((resolve) => setTimeout(resolve, 0));
  };

  const failing = () => {
    const calls: number[] = [];

    const native: NativeScrypt = (_p, _s, _l, _o, done) => (
      calls.push(1),
      done(new Error('memory limit exceeded'), new Uint8Array())
    );

    return { native, calls };
  };

  it('reports JavaScript from the first failure on, in the module instance, and stops asking the native one', async () => {
    const { native, calls } = failing();
    const fresh = await freshWith(native);
    const first = fresh.scryptVerifier();
    const second = fresh.scryptVerifier();

    expect(first.runsOnJavaScript?.(phc.hash)).toBe(false);
    expect(second.runsOnJavaScript?.(phc.hash)).toBe(false);

    // The verify that meets the failure still finishes, in JavaScript.
    expect(await first.verify(phc.hash, phc.password)).toBe(true);
    // The failed call, then the canary that also fails.
    expect(calls).toHaveLength(2);

    expect(first.runsOnJavaScript?.(phc.hash)).toBe(true);
    expect(second.runsOnJavaScript?.(phc.hash)).toBe(true);

    expect(await second.verify(phc.hash, phc.password)).toBe(true);
    expect(await second.verify(phc.hash, 'wrong')).toBe(false);
    expect(calls).toHaveLength(2);
  });

  it('logs a failure that a verifier without a logger met first, once a logger arrives', async () => {
    const { native } = failing();
    const fresh = await freshWith(native);
    const warn = vi.fn();
    const quiet = fresh.scryptVerifier();
    const loud = fresh.scryptVerifier();

    expect(await quiet.verify(phc.hash, phc.password)).toBe(true);
    expect(warn).not.toHaveBeenCalled();

    loud.useLogger?.({ warn, error: () => undefined });
    expect(warn).toHaveBeenCalledTimes(1);
    expect(loud.runsOnJavaScript?.(phc.hash)).toBe(true);

    fresh.scryptVerifier().useLogger?.({ warn, error: () => undefined });
    expect(warn).toHaveBeenCalledTimes(1);
  });

  it('logs a failure met by a verifier without a logger through the logger another verifier was given', async () => {
    const { native } = failing();
    const fresh = await freshWith(native);
    const warn = vi.fn();
    const quiet = fresh.scryptVerifier();

    fresh.scryptVerifier().useLogger?.({ warn, error: () => undefined });
    expect(await quiet.verify(phc.hash, phc.password)).toBe(true);
    expect(warn).toHaveBeenCalledTimes(1);
  });

  it('logs one warning when two verifies are in flight before the first native callback', async () => {
    const { native, calls } = deferred();
    const fresh = await freshWith(native);
    const warn = vi.fn();
    const verifier = fresh.scryptVerifier();

    verifier.useLogger?.({ warn, error: () => undefined });

    const both = Promise.all([
      verifier.verify(phc.hash, phc.password),
      verifier.verify(phc.hash, phc.password),
    ]);

    expect(calls).toHaveLength(2);
    // Both calls fail, then both canaries fail.
    await answer(calls.slice(0, 2), 'fail');
    await answer(calls.slice(2, 4), 'fail');
    expect(await both).toStrictEqual([true, true]);
    expect(warn).toHaveBeenCalledTimes(1);
  });

  it('runs no canary for a failure that arrives after the native scrypt was found broken', async () => {
    const { native, calls } = deferred();
    const fresh = await freshWith(native);
    const verifier = fresh.scryptVerifier();

    const both = Promise.all([
      verifier.verify(phc.hash, phc.password),
      verifier.verify(phc.hash, phc.password),
    ]);

    await answer([calls[0] as Call], 'fail');
    await answer([calls[2] as Call], 'fail');
    expect(verifier.runsOnJavaScript?.(phc.hash)).toBe(true);
    await answer([calls[1] as Call], 'fail');
    expect(calls).toHaveLength(3);
    expect(await both).toStrictEqual([true, true]);
  });

  it('logs the parameters of the first canary to fail when two rows with different parameters fail before a logger arrives', async () => {
    const { native, calls } = deferred();
    const fresh = await freshWith(native);
    const [, second] = SCRYPT as unknown as [unknown, (typeof SCRYPT)[number]];
    const verifier = fresh.scryptVerifier();
    const warn = vi.fn();

    const both = Promise.all([
      verifier.verify(phc.hash, phc.password),
      verifier.verify(second.hash, second.password),
    ]);

    // The second row's call fails first, then the first row's; the second row's canary fails first.
    await answer([calls[1] as Call], 'fail');
    await answer([calls[0] as Call], 'fail');
    await answer([calls[2] as Call], 'fail');
    await answer([calls[3] as Call], 'fail');
    expect(await both).toStrictEqual([true, true]);
    verifier.useLogger?.({ warn, error: () => undefined });

    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn.mock.calls[0]?.[1]).toMatchObject({ cost: 16, blockSize: 1, parallelism: 1 });
  });

  it("logs through a verifier's own logger, not the latest one", async () => {
    const { native } = failing();
    const fresh = await freshWith(native);
    const first = fresh.scryptVerifier();
    const second = fresh.scryptVerifier();
    const own = vi.fn();
    const latest = vi.fn();

    first.useLogger?.({ warn: own, error: () => undefined });
    second.useLogger?.({ warn: latest, error: () => undefined });
    expect(await first.verify(phc.hash, phc.password)).toBe(true);
    expect(own).toHaveBeenCalledTimes(1);
    expect(latest).not.toHaveBeenCalled();
  });

  it('keeps only the row native refused in JavaScript when the canary still passes', async () => {
    const { native, calls } = refusing();
    const fresh = await freshWith(native);
    const warn = vi.fn();
    const verifier = fresh.scryptVerifier();
    const [, other] = SCRYPT as unknown as [unknown, (typeof SCRYPT)[number]];

    verifier.useLogger?.({ warn, error: () => undefined });
    expect(verifier.runsOnJavaScript?.(phc.hash)).toBe(false);
    expect(await verifier.verify(phc.hash, phc.password)).toBe(true);

    // The failed call, then the canary that passes: this row is remembered, nothing else moves.
    expect(calls).toStrictEqual([32, 16]);
    expect(verifier.runsOnJavaScript?.(phc.hash)).toBe(true);
    expect(verifier.runsOnJavaScript?.(other.hash)).toBe(false);

    expect(await verifier.verify(phc.hash, phc.password)).toBe(true);
    expect(calls).toStrictEqual([32, 16]);

    expect(warn).toHaveBeenCalledTimes(1);

    const [message, fields] = warn.mock.calls[0] as [string, Record<string, unknown>];

    expect(message).toContain('native scrypt refused these parameters');
    expect(fields).toMatchObject({ cost: 1024, blockSize: 8, parallelism: 1, keyLength: 32 });
    expect(JSON.stringify([message, fields])).not.toContain(phc.hash);
  });

  it('remembers a refused row once when two verifies of it are in flight', async () => {
    const { native, calls } = deferred();
    const fresh = await freshWith(native);
    const warn = vi.fn();
    const verifier = fresh.scryptVerifier();

    verifier.useLogger?.({ warn, error: () => undefined });

    const both = Promise.all([
      verifier.verify(phc.hash, phc.password),
      verifier.verify(phc.hash, phc.password),
    ]);

    await answer(calls.slice(0, 2), 'fail');
    await answer(calls.slice(2, 4), 'ok');
    expect(await both).toStrictEqual([true, true]);
    expect(warn).toHaveBeenCalledTimes(1);
  });

  it('remembers 64 refused rows and, refusing a 65th, moves every row to JavaScript with one warning', async () => {
    const { native } = refusing();
    const fresh = await freshWith(native);
    const verifier = fresh.scryptVerifier();
    const warn = vi.fn();
    const row = (r: number) => `$scrypt$ln=4,r=${r},p=1$${b64(16, 1)}$${b64(32, 2)}`;
    const normal = `$scrypt$ln=14,r=8,p=1$${b64(16, 3)}$${b64(32, 4)}`;

    verifier.useLogger?.({ warn, error: () => undefined });

    for (let r = 1; r <= 64; r++) await verifier.verify(row(r), 'x');

    expect(verifier.runsOnJavaScript?.(row(64))).toBe(true);
    expect(verifier.runsOnJavaScript?.(row(65))).toBe(false);
    expect(verifier.runsOnJavaScript?.(normal)).toBe(false);
    expect(warn).toHaveBeenCalledTimes(64);

    await verifier.verify(row(65), 'x');
    expect(verifier.runsOnJavaScript?.(normal)).toBe(true);
    expect(warn).toHaveBeenCalledTimes(65);
    expect(warn.mock.calls[64]?.[0]).toContain('more than 64 different parameter sets');
  });

  it('keeps rows that differ only in key length or only in p apart', async () => {
    const { native } = refusing();
    const fresh = await freshWith(native);
    const verifier = fresh.scryptVerifier();
    const base = (p: number, key: number) => `$scrypt$ln=4,r=1,p=${p}$${b64(16, 1)}$${b64(key, 2)}`;

    await verifier.verify(base(1, 32), 'x');

    expect(verifier.runsOnJavaScript?.(base(1, 32))).toBe(true);
    expect(verifier.runsOnJavaScript?.(base(1, 48))).toBe(false);
    expect(verifier.runsOnJavaScript?.(base(2, 32))).toBe(false);
  });

  it('does not start the JavaScript before the canary has settled', async () => {
    const { native, calls } = deferred();
    const fresh = await freshWith(native);
    const verifier = fresh.scryptVerifier();
    const started = vi.fn();

    const bound = <T>(work: () => Promise<T>): Promise<T> => {
      started();

      return work();
    };

    const done = verifier.verify(phc.hash, phc.password, bound);

    await answer([calls[0] as Call], 'fail');
    expect(calls).toHaveLength(2);
    expect(started).not.toHaveBeenCalled();
    await answer([calls[1] as Call], 'ok');
    expect(await done).toBe(true);
    expect(started).toHaveBeenCalledTimes(1);
  });

  it('passes the canary on the real native scrypt', async () => {
    const real = findNativeScrypt();

    expect(real === undefined || (await nativeWorks(real))).toBe(true);
  });

  it('never asks the native scrypt about a row with a key above 64 bytes', async () => {
    const calls: number[] = [];

    const recording: NativeScrypt = (_p, _s, length, _o, done) => (
      calls.push(length),
      done(null, new Uint8Array(length))
    );

    const fresh = await freshWith(recording);
    const verifier = fresh.scryptVerifier();
    const long = `$scrypt$ln=4,r=1,p=1$${b64(16, 1)}$${b64(65, 2)}`;
    const normal = `$scrypt$ln=14,r=8,p=1$${b64(16, 3)}$${b64(32, 4)}`;

    expect(await verifier.verify(long, 'x')).toBe(false);
    expect(calls).toHaveLength(0);
    expect(verifier.runsOnJavaScript?.(normal)).toBe(false);
  });

  it('logs once, naming N, r and p and never the hash or password', async () => {
    const { native } = failing();
    const fresh = await freshWith(native);
    const warn = vi.fn();
    const verifier = fresh.scryptVerifier();

    verifier.useLogger?.({ warn, error: () => undefined });
    await verifier.verify(phc.hash, phc.password);
    await verifier.verify(phc.hash, 'wrong');

    expect(warn).toHaveBeenCalledTimes(1);

    const [message, fields] = warn.mock.calls[0] as [string, Record<string, unknown>];

    expect(Object.keys(fields).sort()).toStrictEqual(['blockSize', 'cost', 'error', 'parallelism']);
    expect(fields['error']).toBe('Error');
    expect(JSON.stringify([message, fields])).not.toContain(phc.password);
    expect(JSON.stringify([message, fields])).not.toContain(phc.hash);
  });

  it('survives a logger that throws', async () => {
    const { native } = failing();
    const fresh = await freshWith(native);
    const verifier = fresh.scryptVerifier();

    verifier.useLogger?.({
      warn: () => {
        throw new Error('log sink down');
      },
      error: () => undefined,
    });

    expect(await verifier.verify(phc.hash, phc.password)).toBe(true);
  });

  it('leaves no unhandled rejection when the logger rejects', async () => {
    const unhandled = vi.fn();
    const { native } = failing();
    const fresh = await freshWith(native);
    const verifier = fresh.scryptVerifier();
    let warned = 0;

    verifier.useLogger?.({
      // Typed to return nothing, but an async logger type-checks too.
      warn: (() => {
        warned += 1;

        return Promise.reject(new Error('log sink down'));
      }) as () => void,
      error: () => undefined,
    });

    process.on('unhandledRejection', unhandled);

    try {
      expect(await verifier.verify(phc.hash, phc.password)).toBe(true);
      await new Promise((resolve) => setTimeout(resolve, 0));
    } finally {
      process.off('unhandledRejection', unhandled);
    }

    expect(warned).toBe(1);
    expect(unhandled).not.toHaveBeenCalled();
  });

  it('keeps reporting a place-free native verify while the native scrypt works', async () => {
    const fresh = await freshWith((_p, _s, length, _o, done) => done(null, new Uint8Array(length)));
    const verifier = fresh.scryptVerifier();

    expect(await verifier.verify(phc.hash, phc.password)).toBe(false);
    expect(verifier.runsOnJavaScript?.(phc.hash)).toBe(false);
  });

  it('gives later sign-ins a refusable place through admit once the native scrypt has failed', async () => {
    const { native } = failing();
    const fresh = await freshWith(native);

    const hasher = fresh.migratingHasher({
      current: plainHasher(),
      legacy: [fresh.scryptVerifier()],
      maxConcurrentVerifies: 1,
      maxQueuedVerifies: 4,
      maxVerifiesPerAccount: 1,
    });

    // Native at first: no place, so no refusal.
    expect(hasher.admit?.(phc.hash)).toBeUndefined();
    expect(await hasher.verify(phc.hash, phc.password)).toBe(true);

    const place = hasher.admit?.(phc.hash);

    expect(place).toBeTruthy();
    // One place per stored hash: the next sign-in on it is refused, not left waiting.
    expect(hasher.admit?.(phc.hash)).toBeNull();
    expect(await place?.verify(phc.password)).toBe(true);
    expect(hasher.admit?.(phc.hash)).toBeTruthy();
  });
});

describe('scrypt: rows the native scrypt refuses for their parameters', () => {
  // OpenSSL needs N below 2^(16r): ln=16 with r=1 is refused whatever maxmem is.
  const odd = `$scrypt$ln=16,r=1,p=1$${b64(16, 1)}$${b64(32, 2)}`;
  const normal = `$scrypt$ln=14,r=8,p=1$${b64(16, 3)}$${b64(32, 4)}`;

  afterEach(() => vi.resetModules());

  it('computes them in JavaScript from the start and leaves every other row native', async () => {
    vi.resetModules();

    const { scryptVerifier: make, migratingHasher } = await import('../../src/legacy-hashes');
    const real = make();

    const hasher = migratingHasher({
      current: plainHasher(),
      legacy: [real],
      maxConcurrentVerifies: 1,
      maxQueuedVerifies: 4,
      maxVerifiesPerAccount: 1,
    });

    // The real native scrypt, on a runtime that has one: the odd row takes a place, the normal one does not.
    const native = findNativeScrypt() !== undefined;

    expect(real.runsOnJavaScript?.(odd)).toBe(true);
    expect(real.runsOnJavaScript?.(normal)).toBe(!native);
    expect(await hasher.verify(odd, 'attacker-guess')).toBe(false);

    // One wrong sign-in on the odd row decided nothing for the process.
    expect(real.runsOnJavaScript?.(normal)).toBe(!native);
    expect(hasher.admit?.(odd)).toBeTruthy();
    expect(hasher.admit?.(odd)).toBeNull();

    expect(hasher.admit?.(normal) === undefined).toBe(native);
  });

  it('takes a place for a row with a key above 64 bytes, on every runtime', () => {
    const long = `$scrypt$ln=4,r=1,p=1$${b64(16, 1)}$${b64(65, 2)}`;
    const short = `$scrypt$ln=4,r=1,p=1$${b64(16, 1)}$${b64(64, 2)}`;
    const verifier = scryptVerifier();

    expect(verifier.recognises(long)).toBe(true);
    expect(verifier.runsOnJavaScript?.(long)).toBe(true);
    expect(verifier.runsOnJavaScript?.(short)).toBe(findNativeScrypt() === undefined);
  });

  it('mirrors the native rules: N below 2^(16r), memory within maxmem', () => {
    expect(nativeAcceptsScrypt({ cost: 2 ** 14, blockSize: 8, parallelism: 1 }, 32)).toBe(true);
    expect(nativeAcceptsScrypt({ cost: 2 ** 16, blockSize: 1, parallelism: 1 }, 32)).toBe(false);
    expect(nativeAcceptsScrypt({ cost: 2 ** 15, blockSize: 1, parallelism: 1 }, 32)).toBe(true);
    // Memory past maxmem: N = 2 with p blocks beside it leaves no room (the edge is p = 8).
    expect(nativeAcceptsScrypt({ cost: 2, blockSize: 1024, parallelism: 8 }, 32)).toBe(true);
    expect(nativeAcceptsScrypt({ cost: 2, blockSize: 1024, parallelism: 9 }, 32)).toBe(false);
    expect(nativeAcceptsScrypt({ cost: 2, blockSize: 9999, parallelism: 16 }, 32)).toBe(false);
  });

  // Pure cases only: the native scrypt is never called with parameters this large.
  it('refuses N * r * p past 2^20 (the workerd cost cap) though everything else fits', () => {
    expect(nativeAcceptsScrypt({ cost: 2 ** 14, blockSize: 8, parallelism: 8 }, 32)).toBe(true);
    expect(nativeAcceptsScrypt({ cost: 2 ** 14, blockSize: 8, parallelism: 9 }, 32)).toBe(false);

    // OpenSSL's own block length and N limits lie beyond the cap.
    expect(nativeAcceptsScrypt({ cost: 2 ** 12, blockSize: 4099, parallelism: 4094 }, 32)).toBe(
      false,
    );

    expect(nativeAcceptsScrypt({ cost: 2 ** 32, blockSize: 3, parallelism: 1 }, 32)).toBe(false);
  });

  it('refuses a key above 64 bytes (Deno before 2.8) though everything else fits', () => {
    expect(nativeAcceptsScrypt({ cost: 16, blockSize: 1, parallelism: 1 }, 64)).toBe(true);
    expect(nativeAcceptsScrypt({ cost: 16, blockSize: 1, parallelism: 1 }, 65)).toBe(false);
    expect(nativeAcceptsScrypt({ cost: 16, blockSize: 1, parallelism: 1 }, 128)).toBe(false);
  });

  it('agrees with the real native scrypt on the cases it names', async () => {
    const native = findNativeScrypt();

    if (!native) return;

    for (const row of [
      { cost: 2 ** 16, blockSize: 1, parallelism: 1 },
      { cost: 2 ** 15, blockSize: 1, parallelism: 1 },
      { cost: 2 ** 14, blockSize: 8, parallelism: 1 },
      { cost: 2, blockSize: 1024, parallelism: 8 },
      { cost: 2, blockSize: 1024, parallelism: 9 },
      { cost: 2, blockSize: 9999, parallelism: 16 },
      { cost: 2 ** 14, blockSize: 8, parallelism: 8 },
      { cost: 2 ** 14, blockSize: 8, parallelism: 9 },
      { cost: 2 ** 4, blockSize: 1, parallelism: 1, length: 64 },
      { cost: 2 ** 4, blockSize: 1, parallelism: 1, length: 65 },
      { cost: 2 ** 4, blockSize: 1, parallelism: 1, length: 128 },
    ]) {
      const parameters = { length: 32, ...row };

      const refused = await new Promise<boolean>((resolve) => {
        try {
          native(
            utf8('p'),
            utf8('saltsalt'),
            parameters.length,
            {
              N: parameters.cost,
              r: parameters.blockSize,
              p: parameters.parallelism,
              maxmem: 2 * 128 * parameters.blockSize * parameters.cost + 1024 * 1024,
            },
            (error) => resolve(Boolean(error)),
          );
        } catch {
          resolve(true);
        }
      });

      const accepts = nativeAcceptsScrypt(parameters, parameters.length);

      // What the pre-check accepts native computes. On Node, OpenSSL refuses exactly the
      // rest (keys above 64 bytes and N * r * p above 2^20 aside, which only some runtimes refuse); Bun, Deno and workerd have their own rules and may compute rows the pre-check refuses.
      expect(!accepts || !refused).toBe(true);

      expect(
        (process.env['AUTH_EXPECT_RUNTIME'] ?? 'node') !== 'node' ||
          parameters.length > 64 ||
          parameters.cost * parameters.blockSize * parameters.parallelism > 2 ** 20 ||
          refused === !accepts,
      ).toBe(true);
    }
  });
});
