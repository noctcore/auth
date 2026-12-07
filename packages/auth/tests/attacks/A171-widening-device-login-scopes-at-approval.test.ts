// A171: widening a device login's scopes at approval.
//
// The approval screen shows the scopes asked for at start. If the approval
// request could carry scopes of its own, a tampered page, a confused route
// or a script in the browser could approve "repo:read" on screen and mint
// "admin" for the CLI; if the start could ask for any scope, a CLI could ask
// for what the app never meant to hand out.
//
// Stopped by: plugins/device-code/approve.ts (an approval that names scopes
//   is refused; the grant is made with the login's scopes as stored at
//   start), plugins/device-code/start.ts (scopes only from the allowlist,
//   empty by default), plugins/device-code/options.ts (no scopes with the
//   session credential), plugins/api-keys/create.ts (`authorizeCreation`
//   checks each scope against the owner).
// Learn: Device codes (/auth/learn/device-codes/)
import { describe, expect, it } from 'vitest';
import { cliMeta, CLIENT, deviceApp, meta } from '../device-code/setup';

describe('A171: widening scopes at approval', () => {
  it('refuses an approval that names scopes, wider or not', async () => {
    const t = deviceApp();
    const owner = await t.user('admin');
    const { deviceCode, userCode } = await t.start({ scopes: ['repo:read'] });

    for (const scopes of [['admin'], ['repo:read'], []])
      expect(
        await t.auth.deviceCode.approve({
          session: owner.session,
          userCode,
          startedOnMyDevice: true,
          scopes,
          meta: meta(),
        } as never),
      ).toMatchObject({ ok: false, code: 'forbidden', reason: 'scopes_fixed_at_start' });

    await t.approve(owner, userCode);

    expect(await t.poll(deviceCode)).toMatchObject({
      ok: true,
      value: { key: { scopes: ['repo:read'] } },
    });
  });

  it('closes the start to scopes off the allowlist', async () => {
    const t = deviceApp({ plugin: { scopes: ['repo:read'] } });

    expect(
      await t.auth.deviceCode.start({
        clientId: CLIENT,
        deviceName: 'box',
        scopes: ['repo:read', 'admin'],
        meta: cliMeta(),
      }),
    ).toMatchObject({ ok: false, reason: 'unknown_scope' });
  });

  it('mints no scope the owner may not hold', async () => {
    const t = deviceApp();
    const owner = await t.user('viewer');
    const { userCode } = await t.start({ scopes: ['admin'] });

    expect(await t.approve(owner, userCode)).toMatchObject({ reason: 'scope_not_permitted' });
    expect(await t.keyStore.listByUser(owner.userId)).toEqual([]);
  });
});
