// A402: polling a device code faster than the interval.
//
// A client that polls as fast as it can loads the server and, with a stolen
// device code, races the real CLI for the credential. RFC 8628 leaves the
// interval to the client; a server that does not keep it has no interval.
//
// Stopped by: plugins/device-code/poll.ts (one poll per interval passes, on a
//   throttle window per login and level; a poll inside it answers
//   `slow_down` and adds 5 seconds for the rest of the code's life; after
//   `MAX_SLOW_DOWNS` the next early poll ends the login with
//   `access_denied`), plugins/device-code/state.ts (the `slow_down` count
//   is an atomic, capped increment on the device code's row).
// Learn: Device codes (/auth/learn/device-codes/)
import { describe, expect, it } from 'vitest';
import { MAX_SLOW_DOWNS } from '../../src/plugins/device-code';
import { deviceApp } from '../device-code/setup';

describe('A402: polling faster than the interval', () => {
  it('answers slow_down inside the interval and raises it by 5 seconds each time', async () => {
    const t = deviceApp();
    const { deviceCode } = await t.start();

    expect(await t.pollNow(deviceCode)).toMatchObject({
      error: 'authorization_pending',
      interval: 5,
    });

    expect(await t.poll(deviceCode, 1_000)).toMatchObject({ error: 'slow_down', interval: 10 });

    // The old interval is no longer enough.
    expect(await t.poll(deviceCode, 5_000)).toMatchObject({ error: 'slow_down', interval: 15 });

    expect(await t.poll(deviceCode, 15_000)).toMatchObject({
      error: 'authorization_pending',
      interval: 15,
    });

    expect(await t.poll(deviceCode, 15_000)).toMatchObject({ error: 'authorization_pending' });
  });

  it('lets one of many racing polls through', async () => {
    const t = deviceApp();
    const { deviceCode } = await t.start();
    const polls = await Promise.all(Array.from({ length: 6 }, () => t.pollNow(deviceCode)));

    expect(polls.filter((p) => !p.ok && p.error === 'authorization_pending')).toHaveLength(1);
  });

  it('ends the login of a client that keeps ignoring it, approved or not', async () => {
    const t = deviceApp();
    const owner = await t.user();
    const { deviceCode, userCode } = await t.start();

    await t.pollNow(deviceCode);

    for (let i = 0; i < MAX_SLOW_DOWNS; i++)
      expect(await t.pollNow(deviceCode)).toMatchObject({ error: 'slow_down' });

    expect(await t.pollNow(deviceCode)).toMatchObject({
      ok: false,
      error: 'access_denied',
      reason: 'polling_too_fast',
    });

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'device_code.refused',
      reason: 'polling_too_fast',
    });

    // Blocked for the rest of the code's life: nothing left to approve or poll.
    expect(await t.approve(owner, userCode)).toMatchObject({ ok: false, code: 'invalid_token' });
    expect(await t.poll(deviceCode, 60_000)).toMatchObject({ error: 'expired_token' });
  });

  it('withholds an approval from a client that ignores the interval', async () => {
    const t = deviceApp();
    const owner = await t.user();
    const { deviceCode, userCode } = await t.start();

    expect(await t.pollNow(deviceCode)).toMatchObject({ error: 'authorization_pending' });
    await t.approve(owner, userCode);

    for (let i = 0; i < MAX_SLOW_DOWNS; i++)
      expect(await t.pollNow(deviceCode)).toMatchObject({ error: 'slow_down' });

    expect(await t.pollNow(deviceCode)).toMatchObject({ error: 'access_denied' });
    expect(await t.keyStore.listByUser(owner.userId)).toEqual([]);
  });
});
