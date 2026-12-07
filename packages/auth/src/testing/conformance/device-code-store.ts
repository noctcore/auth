/**
 * Device-code conformance: the device-code plugin (`@noctcore/auth/device-code`)
 * keeps its logins in the token store, and relies on it for three things
 * this suite checks against your adapter, under concurrency:
 *
 * - a login's rows never replace another login's;
 * - a decision is made once: of an approve and a deny racing, exactly one
 *   decides, and nothing changes it afterwards;
 * - a poll is single use: of concurrent polls of an approved login exactly
 *   one takes the approval, and every poll after it finds no login;
 * - the `slow_down` count is an atomic, capped increment.
 *
 * Run it next to `tokenStoreConformance` on the same store.
 *
 * Guide: Build, "Writing a store adapter".
 */
import assert from 'node:assert/strict';
import { systemClock } from '../../ports/clock';
import type { TokenStore } from '../../ports/stores';
import { DeviceLogins, type Decision, type PendingLogin } from '../../ports/device-logins';
import { times, uniqueId, type ConformanceCase } from '../harness';

function sampleLogin(overrides: Partial<PendingLogin> = {}): PendingLogin {
  const now = systemClock.now();

  return {
    id: uniqueId('login'),
    clientId: 'conformance-cli',
    scopes: ['repo:read'],
    deviceName: 'build-box',
    ip: '203.0.113.7',
    userAgent: 'conformance',
    location: null,
    createdAt: now,
    expiresAt: now + 60_000,
    intervalMs: 5_000,
    grantHash: 'a'.repeat(64),
    ...overrides,
  };
}

/** A login opened in the store, with the keys its flows would use. */
async function opened(logins: DeviceLogins, overrides: Partial<PendingLogin> = {}) {
  const login = sampleLogin(overrides);
  const device = uniqueId('device');
  const userCode = uniqueId('user-code');

  assert.equal(await logins.open(login, device, userCode), true);

  return { login, device, userCode };
}

const approval = (userId: string): Decision => ({
  kind: 'approved',
  userId,
  sessionId: uniqueId('session'),
  keyId: null,
});

export function deviceCodeStoreConformance(store: TokenStore): ConformanceCase[] {
  const logins = new DeviceLogins(store, systemClock);

  return [
    {
      name: 'opens a login and finds it by its device code and its user code',
      async run() {
        const { login, device, userCode } = await opened(logins);

        assert.deepEqual(await logins.byDevice(device), { login, slowDowns: 0, userCode });

        assert.deepEqual(await logins.byUserCode([uniqueId('other'), userCode]), {
          login,
          userCode,
          device,
        });

        assert.equal(await logins.byDevice(uniqueId('device')), null);
        assert.equal(await logins.byUserCode([uniqueId('user-code')]), null);
      },
    },
    {
      name: 'keeps concurrent logins apart, and refuses a user code a live login holds',
      async run() {
        const all = await times(10, () => opened(logins));

        for (const { login, device } of all)
          assert.equal((await logins.byDevice(device))?.login.id, login.id);

        const [first] = all;

        assert.ok(first);
        assert.equal(await logins.open(sampleLogin(), uniqueId('device'), first.userCode), false);
        assert.equal((await logins.byUserCode([first.userCode]))?.login.id, first.login.id);
      },
    },
    {
      name: 'opens a new login over an expired one that held the same user code',
      async run() {
        const stale = await opened(logins, { expiresAt: systemClock.now() - 1 });
        const fresh = sampleLogin();
        const device = uniqueId('device');

        assert.equal(await logins.open(fresh, device, stale.userCode), true);
        assert.equal((await logins.byUserCode([stale.userCode]))?.login.id, fresh.id);
        assert.equal((await logins.byDevice(device))?.login.id, fresh.id);
      },
    },
    {
      name: 'finds no expired login',
      async run() {
        const { device, userCode } = await opened(logins, {
          expiresAt: systemClock.now() - 1,
        });

        assert.equal(await logins.byDevice(device), null);
        assert.equal(await logins.byUserCode([userCode]), null);
      },
    },
    {
      name: 'decides once: of approvals and denials racing exactly one wins, and it never changes',
      async run() {
        const { login, device, userCode } = await opened(logins);

        const results = await times(10, (i) =>
          logins.decide(
            login,
            userCode,
            device,
            i % 2 === 0 ? approval(`user-${i}`) : { kind: 'denied', userId: `user-${i}` },
          ),
        );

        assert.equal(results.filter(Boolean).length, 1);

        const winner = results.indexOf(true);

        assert.equal(await logins.decided(device), true);
        assert.equal(await logins.byUserCode([userCode]), null);
        assert.equal(await logins.decide(login, userCode, device, approval('late')), false);

        assert.equal(
          await logins.decide(login, userCode, device, { kind: 'denied', userId: 'late' }),
          false,
        );

        const taken = await logins.take(device);

        assert.ok(taken);
        assert.equal(taken.userId, `user-${winner}`);
        assert.equal(taken.kind, winner % 2 === 0 ? 'approved' : 'denied');
      },
    },
    {
      name: 'hands an approval to exactly one of many concurrent polls, and to none after it',
      async run() {
        const { login, device, userCode } = await opened(logins);
        const decision = approval('owner');

        assert.equal(await logins.decide(login, userCode, device, decision), true);

        const polls = await times(10, () => logins.take(device));

        assert.deepEqual(
          polls.filter((taken) => taken !== null),
          [decision],
        );

        assert.equal(await logins.take(device), null);
        assert.equal(await logins.byDevice(device), null);
        assert.equal(await logins.decided(device), false);
      },
    },
    {
      name: 'counts slow_down answers atomically and never past the cap',
      async run() {
        const { device } = await opened(logins);
        const counts = await times(10, () => logins.slowDown(device, 3));

        assert.deepEqual(counts.filter((count) => count !== null).sort(), [1, 2, 3]);

        assert.equal((await logins.byDevice(device))?.slowDowns, 3);
      },
    },
    {
      name: 'closes a login whatever its state',
      async run() {
        const pending = await opened(logins);

        await logins.close(pending.device, pending.userCode);
        assert.equal(await logins.byDevice(pending.device), null);
        assert.equal(await logins.byUserCode([pending.userCode]), null);

        const decided = await opened(logins);

        await logins.decide(decided.login, decided.userCode, decided.device, approval('owner'));
        await logins.close(decided.device, decided.userCode);
        assert.equal(await logins.take(decided.device), null);
      },
    },
  ];
}
