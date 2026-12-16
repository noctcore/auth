// A214: holding sign-ins with a flood of legacy verifies.
//
// Login verifies the stored hash on every attempt, a locked account and a
// spent IP budget included, and an imported hash costs its old format's CPU
// (a cost 12 bcrypt verify about 0.3 s of JavaScript). An attacker who knows
// imported addresses sends many sign-ins at once to slow every other request.
// A bound on verifies at once must not become a new door in turn: answering
// the excess as a wrong password would count against the owner and let the
// flood lock them out, and an answer only imported accounts get would name
// them to anyone who can see it.
//
// Stopped by: legacy-hashes/verify-queue.ts and legacy-hashes/verifier.ts
//   (`migratingHasher`: at most `maxConcurrentVerifies` legacy verifies run,
//   the rest wait in lines per stored hash served in turn; a sign-in takes a
//   place with `admit`, and there is none past `maxQueuedVerifies` waiting or
//   `maxVerifiesPerAccount` for one stored hash), flows/login.ts (with no
//   place, the answer is `rate_limited`, the login rate limit's code, before
//   the IP's daily budget or the lockout gate is touched, so nothing is
//   counted; current-format hashes and unknown addresses take no place; a
//   sign-in with a valid trusted-device cookie takes a reserve place, one per
//   stored hash and four in all).
// Not stopped: cookies for four other still-imported accounts use up the
//   shared reserve (probe L), one cookie for an account whose stored value is
//   the owner's (one fixed salt, one password) takes the owner's own reserve
//   place (probe M), and so does a stolen copy of the owner's cookie, and the sign-ins admitted
//   before a native scrypt first fails at run time (their verify may start after it) wait without limit in their JavaScript fallback
//   (tests/legacy-hashes/migrating-hasher.test.ts); later sign-ins take a place through `admit` once
//   the scrypt verifier reports `runsOnJavaScript` (tests/legacy-hashes/scrypt.test.ts).
// Learn: Passwords (/auth/learn/passwords/)
import { describe, expect, it, vi } from 'vitest';

import { toPublicError } from '../../src';
import {
  type LegacyHashVerifier,
  migratingHasher,
  type MigratingHasherOptions,
} from '../../src/legacy-hashes';
import { plainHasher } from '../../src/testing';
import { meta, settled, setup } from './support';

const VICTIM = 'imported@example.com';
const RIGHT = 'the right passphrase';

/** An imported format whose verifies wait until the test lets them finish. */
function heldFormat() {
  const waiting: Array<() => void> = [];
  const started: string[] = [];

  const verifier: LegacyHashVerifier = {
    name: 'held',
    recognises: (hash) => hash.startsWith('held$'),
    async verify(hash, password) {
      started.push(hash);
      await new Promise<void>((resolve) => waiting.push(resolve));

      return password === RIGHT;
    },
  };

  const finishAll = async () => {
    // Each round first lets the sign-ins under way reach their verify.
    for (let round = 0; round < 200; round++) {
      await settled();

      if (waiting.length === 0) return;

      waiting.splice(0).forEach((resolve) => resolve());
    }
  };

  return { verifier, started, finishAll };
}

function app(bounds: Omit<MigratingHasherOptions, 'current' | 'legacy'> = {}) {
  const held = heldFormat();
  const current = plainHasher();

  const env = setup({
    password: {
      hasher: migratingHasher({ current, legacy: [held.verifier], ...bounds }),
      breachCheck: false,
    },
  });

  async function importUser(email: string, passwordHash: string) {
    const user = await env.stores.users.create({ email: email as never, passwordHash });

    await settled();

    if (!user) throw new Error('not created');

    return user.id;
  }

  let ips = 0;

  /** One sign-in from an address of its own, as a spread-out flood sends them. */
  const login = (email: string, password: string) =>
    env.auth.login({ email, password, meta: meta(`198.18.${ips >> 8}.${ips++ & 255}`) });

  return { ...env, held, current, importUser, login };
}

describe('A214: holding sign-ins with a flood of legacy verifies', () => {
  it('probe A: a flood against one imported account runs two verifies of it; the rest are refused at once', async () => {
    const env = app();

    await env.importUser(VICTIM, 'held$victim');

    const flood = Array.from({ length: 40 }, () => env.login(VICTIM, 'a wrong guess'));

    await settled();
    // The default per-account bound: two verifies started, the rest already answered.
    expect(env.held.started).toHaveLength(2);

    await env.held.finishAll();

    const answers = (await Promise.all(flood)).map((r) => (r.ok ? 'ok' : toPublicError(r)));

    expect(answers.filter((a) => a !== 'ok' && a.code === 'invalid_credentials')).toHaveLength(2);
    expect(answers.filter((a) => a !== 'ok' && a.code === 'rate_limited')).toHaveLength(38);
    expect(answers).toContainEqual({ code: 'rate_limited', retryAfterSeconds: 1 });
    expect(env.held.started).toHaveLength(2);
  });

  it('probe B: a refused sign-in is not counted, so the flood cannot lock the owner out through it', async () => {
    const env = app();

    await env.importUser(VICTIM, 'held$victim');

    const flood = Array.from({ length: 40 }, () => env.login(VICTIM, 'a wrong guess'));

    await settled();

    // The owner's right password, sent during the flood: told to retry, not told
    // it is wrong, and no counter but the per-IP login rate limit moves.
    const increments = vi.spyOn(env.stores.counters, 'increment');
    const during = await env.login(VICTIM, RIGHT);

    expect(
      increments.mock.calls.map(([key]) => key.split(':').slice(0, 2).join(':')),
    ).toStrictEqual(['rl:login']);

    increments.mockRestore();

    expect(!during.ok && toPublicError(during)).toStrictEqual({
      code: 'rate_limited',
      retryAfterSeconds: 1,
    });

    await env.held.finishAll();
    await Promise.all(flood);

    // Forty wrong guesses counted would lock the account; two did, and it stays open.
    const after = env.login(VICTIM, RIGHT);

    await env.held.finishAll();
    expect((await after).ok).toBe(true);

    const reasons = env.audit.events
      .filter((event) => event.type === 'login.failure')
      .map((event) => event.reason);

    expect(reasons.filter((reason) => reason === 'verify_queue_full')).toHaveLength(39);
    expect(reasons.filter((reason) => reason === 'wrong_password')).toHaveLength(2);
  });

  it('probe C: the refusal is the login rate limit answer, and unbounded accounts are never refused by it', async () => {
    const env = app();

    await env.importUser(VICTIM, 'held$victim');
    await env.importUser('current@example.com', await env.current.hash(RIGHT));

    const flood = Array.from({ length: 40 }, () => env.login(VICTIM, 'a wrong guess'));

    await settled();

    const refused = await env.login(VICTIM, 'a wrong guess');

    // Eleven sign-ins from one address in a minute: the login door's own limit.
    let limited = null as Awaited<ReturnType<typeof env.auth.login>> | null;

    for (let i = 0; i < 11; i++)
      limited = await env.auth.login({
        email: `nobody-${i}@example.com`,
        password: 'a wrong guess',
        meta: meta('203.0.113.99'),
      });

    if (refused.ok || !limited || limited.ok) throw new Error('expected two refusals');

    expect(limited.reason).toBe('rate_limited:login');
    // The same public shape: the code, and when to retry.
    expect(Object.keys(toPublicError(refused))).toStrictEqual(Object.keys(toPublicError(limited)));
    expect(toPublicError(refused).code).toBe(toPublicError(limited).code);

    // While the flood holds its places, an unknown address and a current-format
    // account answer as they always do.
    const nobody = await env.login('nobody@example.com', RIGHT);
    const current = await env.login('current@example.com', RIGHT);

    expect(!nobody.ok && nobody.code).toBe('invalid_credentials');
    expect(current.ok).toBe(true);

    await env.held.finishAll();
    await Promise.all(flood);
  });

  it('probe D: a flood on one imported account does not hold another imported account behind it', async () => {
    const env = app({ maxConcurrentVerifies: 1, maxVerifiesPerAccount: 4 });

    await env.importUser(VICTIM, 'held$victim');
    await env.importUser('other@example.com', 'held$other');

    const flood = Array.from({ length: 10 }, () => env.login(VICTIM, 'a wrong guess'));

    await settled();

    const other = env.login('other@example.com', RIGHT);

    await env.held.finishAll();
    await Promise.all(flood);

    expect((await other).ok).toBe(true);
    // Served in turn: the other account's verify is the third to start, not the fifth.
    expect(env.held.started.indexOf('held$other')).toBe(2);
  });

  it('probe E: past maxQueuedVerifies waiting in all, a further imported account is refused, and gets its turn after', async () => {
    const env = app({ maxConcurrentVerifies: 1, maxQueuedVerifies: 3, maxVerifiesPerAccount: 1 });

    for (let i = 0; i < 5; i++) await env.importUser(`imported-${i}@example.com`, `held$${i}`);

    const held = Array.from({ length: 4 }, (_, i) =>
      env.login(`imported-${i}@example.com`, 'a wrong guess'),
    );

    await settled();

    const refused = await env.login('imported-4@example.com', RIGHT);

    expect(!refused.ok && refused.code).toBe('rate_limited');

    await env.held.finishAll();
    await Promise.all(held);

    const later = env.login('imported-4@example.com', RIGHT);

    await env.held.finishAll();
    expect((await later).ok).toBe(true);
  });

  /** The owner signs in once and keeps the device cookie; the account then holds its imported hash again. */
  async function ownerWithDevice(env: ReturnType<typeof app>, email: string, hash: string) {
    const userId = await env.importUser(email, hash);
    const first = env.auth.login({ email, password: RIGHT, meta: meta('192.0.2.1') });

    await env.held.finishAll();

    const signedIn = await first;

    if (!signedIn.ok || signedIn.value.kind !== 'session') throw new Error('first sign-in failed');

    // The sign-in rewrote the hash; put the imported one back, as before that sign-in.
    await env.stores.users.setPasswordHash(userId, hash);

    return { userId, deviceToken: signedIn.value.session.deviceCookie.value };
  }

  /** Imported accounts with no cookie, each sent enough wrong sign-ins to hold its two places. */
  async function fillPool(env: ReturnType<typeof app>, accounts: number, owner: string) {
    const flood: Array<ReturnType<typeof env.login>> = [];

    for (let i = 0; i < accounts; i++) {
      const email = i === 0 ? owner : `flood-${i}@example.com`;

      if (i > 0) await env.importUser(email, `held$flood-${i}`);

      for (let k = 0; k < 3; k++) flood.push(env.login(email, 'a wrong guess'));
    }

    await settled();

    return flood;
  }

  it('probe F: the owner with a trusted-device cookie signs in during a flood that fills every place', async () => {
    const env = app();
    const { deviceToken } = await ownerWithDevice(env, VICTIM, 'held$victim');
    // 17 accounts at two places each fill the 34 places (2 running, 32 waiting) of the defaults.
    const flood = await fillPool(env, 17, VICTIM);

    // Without the cookie: refused, as in probe B.
    const without = await env.login(VICTIM, RIGHT);

    expect(!without.ok && without.code).toBe('rate_limited');

    // An imported account outside the flood is refused as well: the whole pool is full.
    await env.importUser('stranger@example.com', 'held$stranger');

    const stranger = await env.login('stranger@example.com', RIGHT);

    expect(!stranger.ok && stranger.code).toBe('rate_limited');

    // With it: the sign-in waits its turn through the account's line and succeeds.
    const owner = env.auth.login({
      email: VICTIM,
      password: RIGHT,
      deviceToken,
      meta: meta('192.0.2.1'),
    });

    await env.held.finishAll();
    await Promise.all(flood);
    expect((await owner).ok).toBe(true);
  });

  /** Cookie holders for `count` other imported accounts each send four wrong sign-ins during the flood. */
  async function ownerAgainstCookieHolders(count: number, sharedHash = false) {
    const env = app();
    const { deviceToken } = await ownerWithDevice(env, VICTIM, 'held$victim');
    const holders: Array<[string, string]> = [];

    for (let i = 0; i < count; i++) {
      const email = `holder-${i}@example.com`;

      const hash = sharedHash ? 'held$victim' : `held$holder-${i}`;

      holders.push([email, (await ownerWithDevice(env, email, hash)).deviceToken]);
    }

    const flood = await fillPool(env, 17, VICTIM);
    let ips = 0;

    const holding = holders.flatMap(([email, token]) =>
      Array.from({ length: 4 }, () =>
        env.auth.login({
          email,
          password: 'a wrong guess',
          deviceToken: token,
          meta: meta(`198.19.${ips >> 8}.${ips++ & 255}`),
        }),
      ),
    );

    await settled();

    const owner = env.auth.login({
      email: VICTIM,
      password: RIGHT,
      deviceToken,
      meta: meta('192.0.2.1'),
    });

    await env.held.finishAll();
    await Promise.all([...flood, ...holding]);

    return owner;
  }

  it('probe J: cookies for two other imported accounts cannot use up the reserve; the owner still signs in', async () => {
    expect((await ownerAgainstCookieHolders(2)).ok).toBe(true);
  });

  it('probe K: cookies for three other imported accounts still leave the owner a reserved place', async () => {
    expect((await ownerAgainstCookieHolders(3)).ok).toBe(true);
  });

  it('probe L: cookies for four other imported accounts use up the shared reserve and the owner is refused (documented, not stopped)', async () => {
    const owner = await ownerAgainstCookieHolders(4);

    expect(!owner.ok && owner.code).toBe('rate_limited');
  });

  it("probe M: one cookie for another account whose stored value is the owner's takes the owner's reserve place (documented, not stopped)", async () => {
    const owner = await ownerAgainstCookieHolders(1, true);

    expect(!owner.ok && owner.code).toBe('rate_limited');
  });

  it("probe G: a forged cookie, or another account's cookie, takes no reserved place", async () => {
    const env = app();
    const { deviceToken } = await ownerWithDevice(env, 'other@example.com', 'held$other');

    await env.importUser(VICTIM, 'held$victim');

    const flood = Array.from({ length: 40 }, () => env.login(VICTIM, 'a wrong guess'));

    await settled();

    for (const token of [deviceToken, `${deviceToken}x`, 'forged', deviceToken.slice(0, -2)]) {
      const refused = await env.auth.login({
        email: VICTIM,
        password: RIGHT,
        deviceToken: token,
        meta: meta('192.0.2.7'),
      });

      expect(!refused.ok && refused.code).toBe('rate_limited');
    }

    await env.held.finishAll();
    await Promise.all(flood);
  });

  it('probe H: sign-ins that present a valid cookie are bounded too, by a small reserve', async () => {
    const env = app();
    const { deviceToken } = await ownerWithDevice(env, VICTIM, 'held$victim');

    const trusted = Array.from({ length: 40 }, (_, i) =>
      env.auth.login({
        email: VICTIM,
        password: 'a wrong guess',
        deviceToken,
        meta: meta(`198.19.0.${i}`),
      }),
    );

    await settled();
    // The two places an account has, and one reserved beside them: three verifies started.
    expect(env.held.started.filter((hash) => hash === 'held$victim')).toHaveLength(3);

    await env.held.finishAll();

    const answers = (await Promise.all(trusted)).map((r) => (r.ok ? 'ok' : r.code));

    expect(answers.filter((code) => code === 'rate_limited')).toHaveLength(37);
  });

  it('probe I: three concurrent sign-ins from one address show an account is imported (documented, not stopped)', async () => {
    const env = app();

    await env.importUser(VICTIM, 'held$victim');
    await env.importUser('current@example.com', await env.current.hash(RIGHT));

    const attacker = (email: string) =>
      env.auth.login({ email, password: 'a wrong guess', meta: meta('203.0.113.50') });

    const codes = async (email: string) => {
      const burst = [attacker(email), attacker(email), attacker(email)];

      await settled();
      await env.held.finishAll();

      return (await Promise.all(burst)).map((r) => (r.ok ? 'ok' : r.code));
    };

    // The first two hold the account's two places; the third is answered at once.
    expect(await codes(VICTIM)).toStrictEqual([
      'invalid_credentials',
      'invalid_credentials',
      'rate_limited',
    ]);

    expect(await codes('nobody@example.com')).not.toContain('rate_limited');
    expect(await codes('current@example.com')).not.toContain('rate_limited');
  });
});
