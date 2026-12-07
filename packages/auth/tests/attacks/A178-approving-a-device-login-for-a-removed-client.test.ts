// A178: approving a device login for a client the app has removed.
//
// An operator removes a client from `clients` (retired, compromised, or
// never meant to ship), but a login it started a minute earlier is still
// live. If the user could still look it up and approve it, the screen would
// say a disabled client was approved, the approval would issue a key grant,
// and during a rolling deploy an instance still on the old config could pay
// the credential out.
//
// Stopped by: plugins/device-code/approve.ts (lookup and approve refuse a
//   login whose client is no longer configured, `unknown_client`, after the
//   session, the throttles and the code, before any grant or decision is
//   made; deny still works), plugins/device-code/poll.ts (a client that is
//   not configured never polls).
// Learn: Device codes (/auth/learn/device-codes/)
import { describe, expect, it } from 'vitest';
import { MemoryTokenStore } from '../../src/testing';
import { CLIENT, cliMeta, deviceApp, meta } from '../device-code/setup';

describe('A178: approving a device login for a client the app has removed', () => {
  // Both credentials: the check sits before either one's own checks, so a
  // refusal never depends on the API key path.
  it.each(['api-key', 'session'] as const)(
    'refuses lookup and approve with the %s credential, and leaves an old instance nothing to mint',
    async (credential) => {
      const store = new MemoryTokenStore();
      // The instance still on the old config, and the one on the new config,
      // sharing the token store as a rolling deploy does.
      const old = deviceApp({ credential, plugin: { store } });

      const current = deviceApp({
        credential,
        plugin: { store, clients: { [CLIENT]: { name: 'Acme CLI' } } },
      });

      const started = await old.start({ clientId: 'other-cli' });
      const owner = await current.user();
      const refusal = { ok: false, code: 'forbidden', reason: 'unknown_client' };

      expect(
        await current.auth.deviceCode.lookup({
          session: owner.session,
          userCode: started.userCode,
          meta: meta(),
        }),
      ).toEqual(refusal);

      expect(await current.approve(owner, started.userCode)).toEqual(refusal);

      expect(current.audit.events.filter((e) => e.type.startsWith('api_key.'))).toEqual([]);

      expect(current.audit.events.at(-1)).toMatchObject({
        type: 'device_code.refused',
        userId: owner.userId,
        reason: 'unknown_client',
      });

      // No decision was written: the old instance's poll still waits.
      old.clock.advance(5_000);

      expect(
        await old.auth.deviceCode.poll({
          clientId: 'other-cli',
          deviceCode: started.deviceCode,
          meta: cliMeta(),
        }),
      ).toMatchObject({ error: 'authorization_pending' });

      expect(old.audit.events.some((e) => e.type === 'api_key.created')).toBe(false);
    },
  );

  it('counts the refused tries against the approval budget', async () => {
    const store = new MemoryTokenStore();
    const old = deviceApp({ plugin: { store } });

    const current = deviceApp({
      plugin: {
        store,
        clients: { [CLIENT]: { name: 'Acme CLI' } },
        approvalsPerUser: { limit: 2, window: '15m' },
      },
    });

    const started = await old.start({ clientId: 'other-cli' });
    const owner = await current.user();

    for (let i = 0; i < 2; i++)
      expect(await current.approve(owner, started.userCode)).toMatchObject({
        reason: 'unknown_client',
      });

    expect(await current.approve(owner, started.userCode)).toMatchObject({
      ok: false,
      code: 'rate_limited',
    });
  });
});
