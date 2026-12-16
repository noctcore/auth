// The bcrypt verifier: known answers from reference implementations, the
// 72-byte and NUL refusals, strict format detection, its options and the
// event loop during a verify. The attacks through sign-in are A211.
import { afterEach, describe, expect, it, vi } from 'vitest';

import { PI_HEX } from '../../src/legacy-hashes/blowfish-pi';
import { BCRYPT_MAX_PASSWORD_BYTES, bcryptVerifier } from '../../src/legacy-hashes';
import { AuthConfigError } from '../../src/shared/errors';
import { BCRYPT, BCRYPT_EXACTLY_72, BCRYPT_OVER_72 } from './vectors';

const bcrypt = bcryptVerifier();
const [first] = BCRYPT as [(typeof BCRYPT)[number]];

/** The fractional hex digits of pi, by Machin's formula: pi = 16 atan(1/5) - 4 atan(1/239). */
function piHex(digits: number): string {
  const scale = 1n << BigInt(4 * digits + 64);

  const atanInverse = (x: bigint) => {
    let sum = 0n;
    let term = scale / x;

    for (let k = 1n, sign = 1n; term !== 0n; k += 2n, sign = -sign, term /= x * x)
      sum += (sign * term) / k;

    return sum;
  };

  const fraction = (16n * atanInverse(5n) - 4n * atanInverse(239n) - 3n * scale) >> 64n;

  return fraction.toString(16).padStart(digits, '0').slice(0, digits);
}

describe('bcryptVerifier: known answers', () => {
  it.each(BCRYPT)('verifies $hash ($source)', async ({ hash, password }) => {
    expect(bcrypt.recognises(hash)).toBe(true);
    expect(await bcrypt.verify(hash, password)).toBe(true);
  });

  // The wrong passwords on the cheap vectors only: cost 10 takes a JavaScript engine a while.
  it.each(BCRYPT.filter((v) => Number(v.hash.slice(4, 6)) <= 6))(
    'refuses a password one character off for $hash',
    async ({ hash, password }) => {
      expect(await bcrypt.verify(hash, `${password}!`)).toBe(false);
      expect(await bcrypt.verify(hash, password.slice(0, -1))).toBe(password === '');
    },
  );

  it('starts Blowfish from the digits of pi', () => {
    expect(PI_HEX).toHaveLength(1042 * 8);
    expect(PI_HEX).toBe(piHex(PI_HEX.length));
  });

  it('reads $2a$, $2b$ and $2y$ alike, and nothing else', async () => {
    const tail = first.hash.slice(4);

    for (const prefix of ['$2a$', '$2b$', '$2y$'])
      expect(await bcrypt.verify(prefix + tail, first.password)).toBe(true);

    for (const prefix of ['$2x$', '$2$0', '$2c$', '$3a$', '$2A$', '2a$0'])
      expect(bcrypt.recognises(prefix + tail)).toBe(false);
  });
});

describe('bcryptVerifier: what bcrypt cannot tell apart is refused', () => {
  it('refuses a password over 72 bytes that the reference accepts', async () => {
    expect(BCRYPT_MAX_PASSWORD_BYTES).toBe(71);
    expect(await bcrypt.verify(BCRYPT_OVER_72.hash, BCRYPT_OVER_72.password)).toBe(false);
  });

  it('refuses the first 72 bytes of a longer password, which the reference accepts too', async () => {
    // Those 72 bytes are the whole key bcrypt hashed: the reference verifies them.
    expect(await bcrypt.verify(BCRYPT_OVER_72.hash, BCRYPT_OVER_72.password.slice(0, 72))).toBe(
      false,
    );
  });

  it('refuses a password of exactly 72 bytes, and any longer one with the same start', async () => {
    const { hash, password } = BCRYPT_EXACTLY_72;

    expect(await bcrypt.verify(hash, password)).toBe(false);
    expect(await bcrypt.verify(hash, `${password}zzz`)).toBe(false);
  });

  it('counts the limit in UTF-8 bytes, not characters', async () => {
    const { hash } = BCRYPT.find((v) => v.password === 'a'.repeat(71)) as (typeof BCRYPT)[number];

    expect(await bcrypt.verify(hash, 'a'.repeat(71))).toBe(true);
    // 71 characters, 72 bytes: refused like any 72-byte password.
    expect(await bcrypt.verify(hash, `${'a'.repeat(70)}é`)).toBe(false);
  });

  it('refuses a password with a NUL, which a C bcrypt would have cut there', async () => {
    expect(await bcrypt.verify(first.hash, `${first.password}\u0000`)).toBe(false);
    expect(await bcrypt.verify(first.hash, `${first.password}\u0000tail`)).toBe(false);
  });
});

describe('bcryptVerifier: strict format', () => {
  const salt = 'CCCCCCCCCCCCCCCCCCCCC.';
  const digest = 'E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW';

  it.each([
    ['empty', ''],
    ['the prefix only', '$2b$'],
    ['a one-digit cost', `$2b$5$${salt}${digest}`],
    ['cost 03', `$2b$03$${salt}${digest}`],
    ['cost 13 above the default maximum', `$2b$13$${salt}${digest}`],
    ['cost 32', `$2b$32$${salt}${digest}`],
    ['a short salt', `$2b$05$${salt.slice(1)}${digest}`],
    ['a short digest', `$2b$05$${salt}${digest.slice(1)}`],
    ['a long digest', `$2b$05$${salt}${digest}A`],
    ['a character outside the alphabet', `$2b$05$${salt}${digest.slice(0, -1)}+`],
    ['a salt with unused bits set', `$2b$05$CCCCCCCCCCCCCCCCCCCCCC${digest}`],
    ['a digest with unused bits set', `$2b$05$${salt}${digest.slice(0, -1)}X`],
    ['surrounding space', ` $2b$05$${salt}${digest}`],
    ['a trailing newline', `$2b$05$${salt}${digest}\n`],
  ])('does not recognise %s, and refuses it', async (_, hash) => {
    expect(bcrypt.recognises(hash)).toBe(false);
    expect(await bcrypt.verify(hash, first.password)).toBe(false);
  });

  it('refuses values that are not strings, without throwing', async () => {
    for (const value of [null, undefined, 42, {}, ['$2b$']]) {
      expect(bcrypt.recognises(value as never)).toBe(false);
      expect(await bcrypt.verify(value as never, 'x')).toBe(false);
    }

    expect(await bcrypt.verify(first.hash, null as never)).toBe(false);
  });
});

describe('bcryptVerifier: the event loop during a verify', () => {
  afterEach(() => vi.unstubAllGlobals());

  // Cost 10 is 1,024 rounds of the key schedule, tens of milliseconds even in a JIT.
  const slow = BCRYPT.find((v) => v.hash.startsWith('$2y$10$')) as (typeof BCRYPT)[number];

  async function eventsDuringVerify(): Promise<string[]> {
    const events: string[] = [];
    const timer = setTimeout(() => events.push('timer'), 0);
    const verified = await bcrypt.verify(slow.hash, slow.password);

    clearTimeout(timer);
    events.push(`verified ${verified}`);

    return events;
  }

  it('lets a timer run before the verify finishes', async () => {
    expect(await eventsDuringVerify()).toEqual(['timer', 'verified true']);
  });

  it('yields with setTimeout where the runtime has no setImmediate', async () => {
    vi.stubGlobal('setImmediate', undefined);

    expect(await eventsDuringVerify()).toEqual(['timer', 'verified true']);
  });

  it('yields with setTimeout on Deno, whose setImmediate runs ahead of its timers', async () => {
    const immediate = vi.fn((callback: () => void) => setTimeout(callback, 0));

    vi.stubGlobal('Deno', {});
    vi.stubGlobal('setImmediate', immediate);

    expect(await eventsDuringVerify()).toEqual(['timer', 'verified true']);
    expect(immediate).not.toHaveBeenCalled();
  });
});

describe('bcryptVerifier: options', () => {
  it('reads a higher cost when maxCost allows it', () => {
    const hash = '$2b$16$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW';

    expect(bcryptVerifier({ maxCost: 16 }).recognises(hash)).toBe(true);
    expect(bcryptVerifier(null).recognises(hash)).toBe(false);
  });

  it('reads cost 12 by default and nothing above it', () => {
    const at = (cost: string) =>
      `$2b$${cost}$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW`;

    expect(bcrypt.recognises(at('12'))).toBe(true);
    expect(bcrypt.recognises(at('13'))).toBe(false);
  });

  it.each([0, 3, 32, 1.5, Number.NaN, '12'])('refuses maxCost %s', (maxCost) => {
    expect(() => bcryptVerifier({ maxCost: maxCost as number })).toThrow(AuthConfigError);
  });
});
