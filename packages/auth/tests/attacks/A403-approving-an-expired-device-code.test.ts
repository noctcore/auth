// A403: approving an expired device code.
//
// A code left on a screen, in a chat or in a phishing mail outlives the
// moment its owner meant it for. If an expired code could still be approved,
// or an approval landing as it expires still counted, the login would live
// longer than its ttl, and an attacker could take their time getting it
// approved.
//
// Stopped by: plugins/device-code/state.ts (every row expires with the login;
//   `byUserCode` finds no expired one, and `decide` writes a decision only
//   if the user code it consumed was still live), plugins/device-code/options.ts
//   (ttl 10 minutes by default, at most 15), plugins/device-code/approve.ts
//   (an expired code answers like a wrong one).
// Learn: Device codes (/auth/learn/device-codes/)
import { describe, expect, it, vi } from 'vitest';
import { deviceApp, meta } from '../device-code/setup';

describe('A403: approving an expired device code', () => {
  it('refuses lookup, approve and deny once the ttl is over, like a wrong code', async () => {
    const t = deviceApp();
    const owner = await t.user();
    const { deviceCode, userCode } = await t.start();

    t.clock.advance(10 * 60_000);

    const refusal = { ok: false, code: 'invalid_token', reason: 'user_code_invalid' };

    expect(await t.approve(owner, userCode)).toEqual(refusal);

    expect(
      await t.auth.deviceCode.deny({ session: owner.session, userCode, meta: meta() }),
    ).toEqual(refusal);

    expect(
      await t.auth.deviceCode.lookup({ session: owner.session, userCode, meta: meta() }),
    ).toEqual(refusal);

    expect(await t.pollNow(deviceCode)).toMatchObject({ error: 'expired_token' });
  });

  it('decides nothing when the code expires during the approval', async () => {
    const t = deviceApp();
    const owner = await t.user();
    const { deviceCode, userCode } = await t.start();
    const consume = t.store.consume.bind(t.store);

    vi.spyOn(t.store, 'consume').mockImplementationOnce(async (purpose, hash) => {
      t.clock.advance(10 * 60_000);

      return consume(purpose, hash);
    });

    expect(await t.approve(owner, userCode)).toMatchObject({ ok: false, code: 'invalid_token' });
    expect(await t.pollNow(deviceCode)).toMatchObject({ error: 'expired_token' });
    expect(await t.keyStore.listByUser(owner.userId)).toEqual([]);
  });

  it('never lets a code live past 15 minutes', async () => {
    const t = deviceApp({ plugin: { ttl: '15m' } });
    const owner = await t.user();

    t.clock.advance(1);

    const { deviceCode, userCode, expiresIn } = await t.start();

    expect(expiresIn).toBe(900);

    // The code is over before freshness is even asked.
    t.clock.advance(15 * 60_000);
    expect(await t.pollNow(deviceCode)).toMatchObject({ error: 'expired_token' });
    expect(await t.approve(owner, userCode)).toMatchObject({ code: 'invalid_token' });
  });
});
