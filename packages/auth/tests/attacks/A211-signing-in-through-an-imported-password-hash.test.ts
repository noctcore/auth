// A211: signing in through an imported password hash.
//
// An app that imported users from another system keeps their old hashes until
// each one signs in. The attacker targets that window: the first 72 bytes of a
// victim's longer password, or a longer password sharing them (bcrypt hashes
// only those 72 bytes, so a C bcrypt accepts any of them), a NUL that a C
// bcrypt would have cut at, a row in a format no verifier reads (to learn from
// the answer or its time that the account exists), a malformed or hostile hash
// string per format (to make the verifier guess, throw or stall), a rehash
// write that fails (to keep the old hash or break the sign-in), and sign-ins
// against an imported bcrypt account to hold the event loop (bcrypt runs in
// JavaScript, and login verifies the stored hash even for a locked account).
//
// Stopped by: legacy-hashes/bcrypt.ts (a password of 72 UTF-8 bytes or more,
//   or with a NUL, is refused after the full work, never truncated; the key
//   schedule runs in slices with a macrotask between them; cost above 12 is
//   not recognised by default), legacy-hashes/
//   verifier.ts (`migratingHasher`: a value no verifier recognises exactly is
//   refused after one current verify against the dummy hash, the work of an
//   account with no password; a throwing verifier is a refusal), the strict
//   parsers in legacy-hashes/scrypt.ts, pbkdf2.ts and encoding.ts (one
//   canonical spelling, bounded parameters), flows/rehash.ts (the new hash is a
//   compare-and-set; a failed write keeps the old hash and is logged).
// Learn: Passwords (/auth/learn/passwords/)
import { describe, expect, it, vi } from 'vitest';

import type { Logger } from '../../src';
import {
  bcryptVerifier,
  migratingHasher,
  pbkdf2Verifier,
  scryptVerifier,
} from '../../src/legacy-hashes';
import { plainHasher } from '../../src/testing';
import {
  BCRYPT,
  BCRYPT_EXACTLY_72,
  BCRYPT_OVER_72,
  PBKDF2,
  SCRYPT,
} from '../legacy-hashes/vectors';
import { meta, recordStoreCalls, settled, setup } from './support';

const IMPORTED = 'imported@example.com';
const legacy = [bcryptVerifier(), scryptVerifier(), pbkdf2Verifier()];

/** An app whose current hasher counts the stored values it verifies against. */
function app(overrides: Parameters<typeof setup>[0] = {}) {
  const base = plainHasher();
  const verified: string[] = [];

  const current = {
    ...base,
    verify: (hash: string, password: string) => (verified.push(hash), base.verify(hash, password)),
  };

  const env = setup({
    password: { hasher: migratingHasher({ current, legacy }), breachCheck: false },
    ...overrides,
  });

  async function importUser(passwordHash: string | null, email = IMPORTED) {
    const user = await env.stores.users.create({ email: email as never, passwordHash });

    await settled();

    if (!user) throw new Error('not created');

    return user.id;
  }

  const login = (password: string, email = IMPORTED) =>
    env.auth.login({ email, password, meta: meta() });

  return { ...env, verified, importUser, login };
}

describe('A211: signing in through an imported password hash', () => {
  it('probe A: the first 72 bytes of a longer bcrypt password, and longer ones sharing them, are refused', async () => {
    const env = app();

    // The C reference verifies every one of these against this hash.
    await env.importUser(BCRYPT_OVER_72.hash);

    expect((await env.login(BCRYPT_OVER_72.password)).ok).toBe(false);
    expect((await env.login(BCRYPT_OVER_72.password.slice(0, 72))).ok).toBe(false);
    expect((await env.login(`${BCRYPT_OVER_72.password.slice(0, 72)}anything`)).ok).toBe(false);
  });

  it('probe A: a password of exactly 72 bytes, or one with a NUL, is refused; 71 bytes sign in', async () => {
    const env = app();
    const at71 = BCRYPT.find((v) => v.password === 'a'.repeat(71)) as (typeof BCRYPT)[number];

    await env.importUser(BCRYPT_EXACTLY_72.hash, 'exactly-72@example.com');
    await env.importUser(at71.hash, 'at-71@example.com');

    expect((await env.login(BCRYPT_EXACTLY_72.password, 'exactly-72@example.com')).ok).toBe(false);
    expect((await env.login(`${'a'.repeat(72)}b`, 'exactly-72@example.com')).ok).toBe(false);
    expect((await env.login(`${'a'.repeat(71)}\u0000`, 'at-71@example.com')).ok).toBe(false);
    expect((await env.login(at71.password, 'at-71@example.com')).ok).toBe(true);
  });

  it('probe B: an unknown format costs what an unknown address and a no-password account cost', async () => {
    const env = app();

    await env.importUser(
      'md5$a1b2c3$0123456789abcdef0123456789abcdef',
      'unknown-format@example.com',
    );

    await env.importUser(null, 'no-password@example.com');
    await env.importUser(await plainHasher().hash('another passphrase'), 'current@example.com');
    const { calls } = recordStoreCalls(env.stores);

    const trace = async (email: string) => {
      env.verified.length = 0;
      calls.length = 0;

      const result = await env.login('a wrong passphrase', email);

      return { ok: result.ok, verifies: env.verified.length, calls: [...calls] };
    };

    const unknownFormat = await trace('unknown-format@example.com');
    const noPassword = await trace('no-password@example.com');
    const nobody = await trace('nobody@example.com');
    const current = await trace('current@example.com');

    // Exactly one verify of the current hasher on every path, and the same round trips.
    expect(unknownFormat).toStrictEqual({ ok: false, verifies: 1, calls: current.calls });
    expect(noPassword).toStrictEqual(unknownFormat);
    expect(nobody).toStrictEqual(unknownFormat);
    expect(current).toStrictEqual(unknownFormat);
  });

  it('probe C: malformed and hostile strings in each format are refused without a throw or a guess', async () => {
    const [bcrypt] = BCRYPT as [(typeof BCRYPT)[number]];
    const [pbkdf2] = PBKDF2 as [(typeof PBKDF2)[number]];
    const [scrypt] = SCRYPT as [(typeof SCRYPT)[number]];

    const hostile = [
      // bcrypt: truncated, the buggy $2x$, a cost that would stall the sign-in, a non-canonical salt.
      bcrypt.hash.slice(0, -1),
      bcrypt.hash.replace('$2a$', '$2x$'),
      bcrypt.hash.replace('$05$', '$31$'),
      bcrypt.hash.replace('CCCCCCCCCCCCCCCCCCCCC.', 'CCCCCCCCCCCCCCCCCCCCCC'),
      // scrypt: 2^30 memory, a cost that is no power of two, padding, a missing part.
      scrypt.hash.replace('ln=10', 'ln=30'),
      'scrypt$1000$salt$8$1$' + 'A'.repeat(86) + '==',
      `${scrypt.hash}==`,
      scrypt.hash.split('$').slice(0, 4).join('$'),
      // PBKDF2: a billion rounds, zero rounds, SHA-1, a mixed alphabet.
      pbkdf2.hash.replace('$1000$', '$999999999$'),
      pbkdf2.hash.replace('$1000$', '$0$'),
      pbkdf2.hash.replace('pbkdf2-sha256', 'pbkdf2-sha1'),
      pbkdf2.hash.replace('$1000$', '$i=1000,l=32$'),
      // Look-alikes: whitespace, a case change, a second hash glued on.
      ` ${bcrypt.hash}`,
      bcrypt.hash.toUpperCase(),
      `${pbkdf2.hash}${pbkdf2.hash}`,
    ];

    for (const [i, hash] of hostile.entries()) {
      const env = app();
      const email = `hostile-${i}@example.com`;

      await env.importUser(hash, email);

      for (const password of [bcrypt.password, scrypt.password, pbkdf2.password]) {
        env.verified.length = 0;
        expect((await env.login(password, email)).ok).toBe(false);
        // Nothing recognised it: the dummy verify ran, and only that.
        expect(env.verified).toHaveLength(1);
      }
    }
  });

  it('probe D: a failed rehash write keeps the old hash, logs, and the sign-in still works', async () => {
    const logger = { warn: vi.fn(), error: vi.fn() } satisfies Logger;
    const env = app({ logger });
    const [pbkdf2] = PBKDF2 as [(typeof PBKDF2)[number]];
    const userId = await env.importUser(pbkdf2.hash);

    vi.spyOn(env.stores.users, 'setPasswordHash').mockRejectedValueOnce(new Error('store down'));

    const first = await env.login(pbkdf2.password);

    expect(first.ok).toBe(true);
    expect((await env.stores.users.findCredentialById(userId))?.passwordHash).toBe(pbkdf2.hash);

    expect(logger.warn).toHaveBeenCalledWith('Password rehash failed', {
      userId,
      error: expect.any(String) as unknown,
    });

    // No secret reaches the log line.
    expect(JSON.stringify(logger.warn.mock.calls)).not.toContain(pbkdf2.hash);
    expect(JSON.stringify(logger.warn.mock.calls)).not.toContain(pbkdf2.password);
    expect(env.audit.types()).not.toContain('password.rehashed');

    // The next sign-in tries again, and this time the current format is stored.
    expect((await env.login(pbkdf2.password)).ok).toBe(true);

    expect((await env.stores.users.findCredentialById(userId))?.passwordHash).toBe(
      await plainHasher().hash(pbkdf2.password),
    );
  });

  it('probe E: a sign-in against an imported bcrypt account does not hold the event loop', async () => {
    const env = app();
    // Cost 10: 1,024 rounds of the key schedule in JavaScript.
    const slow = BCRYPT.find((v) => v.hash.startsWith('$2y$10$')) as (typeof BCRYPT)[number];

    await env.importUser(slow.hash);

    let ticks = 0;
    const ticker = setInterval(() => ticks++, 0);

    try {
      expect((await env.login('a wrong passphrase')).ok).toBe(false);
    } finally {
      clearInterval(ticker);
    }

    // Other work ran while the verify did, again and again.
    expect(ticks).toBeGreaterThan(5);
  });
});
