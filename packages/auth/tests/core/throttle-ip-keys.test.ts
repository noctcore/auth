// The throttle's per-IP keys: every per-IP rate limit and the lockout's
// per-account-and-IP budget count the canonical address, and an IPv6 address
// as its network (a /64 unless `throttle.ipv6Prefix` says otherwise).
import { beforeEach, describe, expect, it } from 'vitest';

import { manualClock, MemoryCounterStore, type ManualClock } from '../../src/testing';
import { accountKey, counterKeys } from '../../src/throttle/counter-keys';
import { Throttle } from '../../src/throttle/throttle';

let clock: ManualClock;
let counters: MemoryCounterStore;
const victim = accountKey('victim@example.com');

beforeEach(() => {
  clock = manualClock();
  counters = new MemoryCounterStore(clock);
});

describe('per-IP keys', () => {
  it('groups IPv6 by a /64 unless told otherwise, and refuses a prefix out of range at boot', () => {
    const throttle = new Throttle(counters, clock);

    expect(throttle.ipv6Prefix).toBe(64);
    expect(throttle.ipKey('2001:db8:1:2::9')).toBe('2001:db8:1:2::/64');
    expect(throttle.ipKey('::ffff:192.0.2.34')).toBe('192.0.2.34');

    const wide = new Throttle(counters, clock, null, 48);

    expect(wide.ipv6Prefix).toBe(48);
    expect(wide.ipKey('2001:db8:1:2::9')).toBe('2001:db8:1::/48');
    expect(new Throttle(counters, clock, undefined, null).ipv6Prefix).toBe(64);
    expect(() => new Throttle(counters, clock, null, 16)).toThrow('throttle.ipv6Prefix');
  });

  it('keys the per-account-and-IP budget on the canonical address and its /64', async () => {
    const t = new Throttle(counters, clock, { perAccountIp: { limit: 2, window: '15m' } });

    expect((await t.gateLogin(victim, '2001:db8:1:2::a')).allowed).toBe(true);
    expect((await t.gateLogin(victim, '2001:DB8:1:2:ffff::b')).allowed).toBe(true);

    expect(await t.gateLogin(victim, '2001:db8:1:2:1:2:3:4')).toEqual({
      allowed: false,
      reason: 'account_ip_budget',
    });

    expect(await counters.get(counterKeys.accountIp(victim, '2001:db8:1:2::/64'))).toMatchObject({
      count: 3,
    });

    // Another /64 has a budget of its own.
    expect((await t.gateLogin(victim, '2001:db8:1:3::a')).allowed).toBe(true);
  });

  it('hands the slot back under the same key whatever the spelling', async () => {
    const t = new Throttle(counters, clock, { perAccountIp: { limit: 1, window: '15m' } });

    expect((await t.gateLogin(victim, '::ffff:192.0.2.34')).allowed).toBe(true);
    await t.loginSucceeded(victim, '192.0.2.34');
    expect(await counters.get(counterKeys.accountIp(victim, '192.0.2.34'))).toBeNull();
    expect((await t.gateLogin(victim, '192.0.2.34')).allowed).toBe(true);
  });
});
