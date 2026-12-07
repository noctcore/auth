// A172: racing an approval against a denial of one device login.
//
// The owner sees a login they did not start and denies it while the code
// is also being approved (by a second tab, by a phished account that knows
// the code, by a double click). If both landed, the deny would show as done
// while the CLI got the credential, or the decision would flip after the
// fact.
//
// Stopped by: ports/device-logins.ts (`decide` consumes the user code
//   atomically and only the call that took it writes a decision, so of an
//   approve and a deny racing exactly one decides; a decided login has no
//   user code left to decide again), plugins/device-code/approve.ts (the
//   loser answers `invalid_token`, and an approval that lost voids the key
//   grant it was issued, which the device code could otherwise redeem).
// Learn: Device codes (/auth/learn/device-codes/)
import { describe, expect, it } from 'vitest';
import { grantToken } from '../../src/plugins/device-code/codes';
import { CLIENT, cliMeta, deviceApp, meta } from '../device-code/setup';

describe('A172: concurrent approve and deny', () => {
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

  it('voids the key grant of an approval that lost the decision', async () => {
    const t = deviceApp();
    const owner = await t.user();
    const { deviceCode, userCode } = await t.start();

    // Another decision takes the user code between the approval's checks
    // (which issued the grant) and its decide.
    const consume = t.store.consume.bind(t.store);
    let denied: unknown = null;

    t.store.consume = async (purpose, hash) => {
      if (purpose === 'device-user-code') {
        t.store.consume = consume;
        denied = await t.auth.deviceCode.deny({ session: owner.session, userCode, meta: meta() });
      }

      return consume(purpose, hash);
    };

    expect(await t.approve(owner, userCode)).toMatchObject({ ok: false, code: 'invalid_token' });
    expect(denied).toMatchObject({ ok: true });

    // The key id is in the audit row; the token is the device code's.
    const issued = t.audit.events.find((e) => e.type === 'api_key.grant_issued');
    const keyId = String(issued?.data?.['key']);
    const grant = `${keyId}.${grantToken(CLIENT, deviceCode)}`;

    expect(await t.auth.apiKeys.createFromGrant({ grant, meta: cliMeta() })).toMatchObject({
      ok: false,
      code: 'invalid_token',
    });

    expect(await t.keyStore.listByUser(owner.userId)).toEqual([]);
  });
});
