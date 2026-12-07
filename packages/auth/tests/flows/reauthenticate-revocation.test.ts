import { describe, expect, it } from 'vitest';
import { refuse } from '../../src';
import { meta, PASSWORD, settled, setup } from './setup';

type Heard = { sessionIds: readonly string[]; reason: string };

describe('reauthenticate reports the session it ends', () => {
  it('tells onSessionsRevoked about the old session after a successful step-up', async () => {
    const heard: Heard[] = [];

    const t = setup({
      hooks: {
        onSessionsRevoked: ({ sessionIds, reason }) => void heard.push({ sessionIds, reason }),
      },
    });

    const { session } = await t.signedInUser();
    const renewed = await t.auth.reauthenticate({ session, password: PASSWORD, meta: meta() });

    if (!renewed.ok) throw new Error(renewed.reason);

    expect(heard).toEqual([{ sessionIds: [session.id], reason: 'reauthenticate' }]);
    expect(renewed.value.session.id).not.toBe(session.id);
  });

  it('still reports it when a beforeSessionCreate hook refuses the reissue', async () => {
    const heard: Heard[] = [];

    const t = setup({
      hooks: {
        beforeSessionCreate: ({ via }) =>
          via === 'reauthenticate' ? refuse('membership_ended') : undefined,
        onSessionsRevoked: ({ sessionIds, reason }) => void heard.push({ sessionIds, reason }),
      },
    });

    const { session } = await t.signedInUser();
    const refused = await t.auth.reauthenticate({ session, password: PASSWORD, meta: meta() });

    expect(refused.ok).toBe(false);
    expect(heard).toEqual([{ sessionIds: [session.id], reason: 'reauthenticate' }]);
  });

  it('does not fail the step-up when the hook throws', async () => {
    const t = setup({
      hooks: {
        onSessionsRevoked: () => {
          throw new Error('socket server down');
        },
      },
    });

    const { session } = await t.signedInUser();
    const renewed = await t.auth.reauthenticate({ session, password: PASSWORD, meta: meta() });

    expect(renewed.ok).toBe(true);
  });

  it('reports nothing for a wrong password, which ends no session', async () => {
    const heard: Heard[] = [];

    const t = setup({
      hooks: {
        onSessionsRevoked: ({ sessionIds, reason }) => void heard.push({ sessionIds, reason }),
      },
    });

    const { session } = await t.signedInUser();

    await t.auth.reauthenticate({ session, password: 'wrong passphrase!', meta: meta() });
    expect(heard).toEqual([]);
  });

  it('writes a session.revoked audit row for the ended session', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    await t.auth.reauthenticate({ session, password: PASSWORD, meta: meta() });

    expect(t.audit.events).toContainEqual(
      expect.objectContaining({ type: 'session.revoked', reason: 'reauthenticate' }),
    );
  });

  it('still reports the ended session when issuing the new one throws', async () => {
    const heard: Heard[] = [];

    const t = setup({
      hooks: {
        beforeSessionCreate: ({ via }) => {
          if (via === 'reauthenticate') throw new Error('store down');
        },
        onSessionsRevoked: ({ sessionIds, reason }) => void heard.push({ sessionIds, reason }),
      },
    });

    const { session } = await t.signedInUser();

    await expect(
      t.auth.reauthenticate({ session, password: PASSWORD, meta: meta() }),
    ).rejects.toThrow('store down');

    expect(heard).toEqual([{ sessionIds: [session.id], reason: 'reauthenticate' }]);
  });

  it('reports nothing when the revoke removed nothing (a lost race)', async () => {
    const heard: Heard[] = [];

    const t = setup({
      hooks: {
        onSessionsRevoked: ({ sessionIds, reason }) => void heard.push({ sessionIds, reason }),
      },
    });

    const { session } = await t.signedInUser();
    const remove = t.stores.sessions.delete.bind(t.stores.sessions);

    // The delete runs but reports nothing removed, as when another call won the race.
    t.stores.sessions.delete = async (userId, ids) => {
      await remove(userId, ids);

      return [];
    };

    await t.auth.reauthenticate({ session, password: PASSWORD, meta: meta() });
    expect(heard).toEqual([]);
    expect(t.audit.events.some((e) => e.type === 'session.revoked')).toBe(false);
  });

  describe('writes exactly one session.revoked audit row per step-up', () => {
    type App = ReturnType<typeof setup>;

    /**
     * An app whose `beforeSessionCreate` hook records how many session.revoked
     * rows exist when the reissue starts, then does `atReissue`.
     */
    function appCountingAtReissue(atReissue?: () => ReturnType<typeof refuse> | undefined) {
      const seen: number[] = [];
      const holder: { app?: App } = {};

      const t = setup({
        hooks: {
          beforeSessionCreate: ({ via }) => {
            if (via !== 'reauthenticate') return undefined;

            seen.push(
              holder.app?.audit.events.filter((e) => e.type === 'session.revoked').length ?? -1,
            );

            return atReissue?.();
          },
        },
      });

      holder.app = t;

      return { t, seen };
    }

    /** Settles, then expects the one row, for this user and reason. */
    async function expectOneRow(t: App, userId: string) {
      await settled();

      const rows = t.audit.events.filter((e) => e.type === 'session.revoked');

      expect(rows).toHaveLength(1);
      expect(rows[0]).toMatchObject({ userId, reason: 'reauthenticate' });
    }

    it('on success, before the reissue starts', async () => {
      const { t, seen } = appCountingAtReissue();
      const { session } = await t.signedInUser();
      const renewed = await t.auth.reauthenticate({ session, password: PASSWORD, meta: meta() });

      expect(renewed.ok).toBe(true);
      expect(seen).toEqual([1]);
      await expectOneRow(t, session.userId);
    });

    it('when the reissue is then refused, before the reissue starts', async () => {
      const { t, seen } = appCountingAtReissue(() => refuse('membership_ended'));
      const { session } = await t.signedInUser();
      const refused = await t.auth.reauthenticate({ session, password: PASSWORD, meta: meta() });

      expect(refused.ok).toBe(false);
      expect(seen).toEqual([1]);
      await expectOneRow(t, session.userId);
    });

    it('when the reissue throws, before the reissue starts', async () => {
      const { t, seen } = appCountingAtReissue(() => {
        throw new Error('store down');
      });

      const { session } = await t.signedInUser();

      await expect(
        t.auth.reauthenticate({ session, password: PASSWORD, meta: meta() }),
      ).rejects.toThrow('store down');

      expect(seen).toEqual([1]);
      await expectOneRow(t, session.userId);
    });

    it('when an onSessionsRevoked hook throws', async () => {
      const t = setup({
        hooks: {
          onSessionsRevoked: () => {
            throw new Error('socket server down');
          },
        },
      });

      const { session } = await t.signedInUser();
      const renewed = await t.auth.reauthenticate({ session, password: PASSWORD, meta: meta() });

      expect(renewed.ok).toBe(true);
      await expectOneRow(t, session.userId);
    });
  });
});
