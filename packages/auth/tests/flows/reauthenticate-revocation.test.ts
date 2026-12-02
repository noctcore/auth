import { describe, expect, it } from 'vitest';
import { refuse } from '../../src';
import { meta, PASSWORD, setup } from './setup';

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
});
