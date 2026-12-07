// A401: replaying a device code after it succeeded.
//
// The device code is a bearer secret in a CLI's memory, a log or a shell
// history. If a poll after the success worked again, anyone who copied the
// code would get a second credential; if two polls racing both won, two
// keys would exist for one approval; and a code copied into another client
// would poll the first client's login.
//
// Stopped by: plugins/device-code/state.ts (`take` consumes the decision
//   atomically, so exactly one poll gets it, and the device code goes with
//   it), plugins/device-code/codes.ts (the code is stored as a hash bound to
//   its client id, so another client finds nothing),
//   plugins/device-code/poll.ts (anything not found answers `expired_token`),
//   plugins/api-keys/create.ts (`createFromGrant` spends the grant once).
// Learn: Device codes (/auth/learn/device-codes/)
import { describe, expect, it } from 'vitest';
import { deviceApp } from '../device-code/setup';

describe('A401: replaying a device code after success', () => {
  for (const credential of ['api-key', 'session'] as const)
    it(`hands the ${credential} to exactly one of many racing polls, and nothing after`, async () => {
      const t = deviceApp({ credential });
      const owner = await t.user();
      const { deviceCode, userCode } = await t.start();

      await t.approve(owner, userCode);
      t.clock.advance(5_000);

      // One passes the interval; the others are early, within the slow_down allowance.
      const polls = await Promise.all(Array.from({ length: 4 }, () => t.pollNow(deviceCode)));
      const won = polls.filter((poll) => poll.ok);

      expect(won).toHaveLength(1);

      for (const poll of polls.filter((p) => !p.ok))
        expect(poll).toMatchObject({ ok: false, error: 'slow_down' });

      for (let i = 0; i < 3; i++)
        expect(await t.poll(deviceCode, 20_000)).toMatchObject({
          ok: false,
          error: 'expired_token',
        });

      // One key, or one session beside the browser's.
      const held =
        credential === 'api-key'
          ? await t.keyStore.listByUser(owner.userId)
          : await t.auth.sessions.list(owner.session);

      expect(held).toHaveLength(credential === 'api-key' ? 1 : 2);
    });

  it('works only for the client that started it', async () => {
    const t = deviceApp();
    const owner = await t.user();
    const { deviceCode, userCode } = await t.start();

    await t.approve(owner, userCode);

    expect(await t.poll(deviceCode, 5_000, 'other-cli')).toMatchObject({ error: 'expired_token' });
    expect(await t.poll(deviceCode)).toMatchObject({ ok: true });
  });
});
