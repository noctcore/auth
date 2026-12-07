// A407: racing an approval against a denial of one device login.
//
// The owner sees a login they did not start and denies it while the code
// is also being approved (by a second tab, by a phished account that knows
// the code, by a double click). If both landed, the deny would show as done
// while the CLI got the credential, or the decision would flip after the
// fact.
//
// Stopped by: plugins/device-code/state.ts (`decide` consumes the user code
//   atomically and only the call that took it writes a decision, so of an
//   approve and a deny racing exactly one decides; a decided login has no
//   user code left to decide again), plugins/device-code/approve.ts (the
//   loser answers `invalid_token`).
// Learn: Device codes (/auth/learn/device-codes/)
import { describe, expect, it } from 'vitest';
import { deviceApp, meta } from '../device-code/setup';

describe('A407: concurrent approve and deny', () => {
  for (const credential of ['api-key', 'session'] as const)
    it(`decides once, and the poll answers the winner (${credential})`, async () => {
      for (let round = 0; round < 5; round++) {
        const t = deviceApp({ credential });
        const owner = await t.user();
        const other = await t.user();
        const { deviceCode, userCode } = await t.start();

        const [approved, denied, alsoApproved] = await Promise.all([
          t.approve(owner, userCode),
          t.auth.deviceCode.deny({ session: owner.session, userCode, meta: meta() }),
          t.approve(other, userCode),
        ]);

        const results = [approved, denied, alsoApproved];

        expect(results.filter((r) => r.ok)).toHaveLength(1);

        for (const loser of results.filter((r) => !r.ok))
          expect(loser).toMatchObject({ code: 'invalid_token' });

        const polled = await t.poll(deviceCode);

        const winner = approved.ok ? owner.userId : other.userId;
        const paid = credential === 'api-key' ? { key: {} } : { userId: winner };

        expect(polled).toMatchObject(
          denied.ok ? { ok: false, error: 'access_denied' } : { ok: true, value: paid },
        );

        // The decision stays as it was.
        expect(await t.approve(owner, userCode)).toMatchObject({ code: 'invalid_token' });

        expect(
          await t.auth.deviceCode.deny({ session: owner.session, userCode, meta: meta() }),
        ).toMatchObject({ code: 'invalid_token' });
      }
    });
});
