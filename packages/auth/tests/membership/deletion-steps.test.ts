// The membership plugin's erasure step, one store answer at a time: what each
// answer of the store does, the order a scope is emptied in, and what is
// revoked and audited. A hand-made store gives the answers the in-memory one
// only gives under a race.
import { describe, expect, it, vi } from 'vitest';

import type { ScopeDecision } from '../../src/core/hooks';
import type { Runtime } from '../../src/plugins/membership/guards';
import { removeMemberships } from '../../src/plugins/membership/deletion';
import type { StoredMember } from '../../src/ports/membership';

const GONE = 'gone';
const SCOPE = 'org_1';

const member = (userId: string, role = 'member'): StoredMember => ({ scope: SCOPE, userId, role });

interface Options {
  readonly members?: readonly StoredMember[];
  readonly answer?: 'done' | 'missing' | 'stale' | 'last_admin';
  readonly revokeSessionsOnChange?: boolean;
}

function runtime({
  members = [member(GONE)],
  answer = 'done',
  revokeSessionsOnChange = false,
}: Options = {}) {
  const store = {
    listByUser: vi.fn(async (userId: string) => members.filter((m) => m.userId === userId)),
    listMembers: vi.fn(async () => [...members]),
    findMember: vi.fn(async (_scope: string, userId: string): Promise<StoredMember | null> => {
      return members.find((m) => m.userId === userId) ?? null;
    }),
    changeRole: vi.fn(async () => 'done' as const),
    removeMember: vi.fn(async (_input: { userId: string }) => answer),
  };

  const core = { emit: vi.fn(async () => {}), revokeAllSessions: vi.fn(async () => {}) };

  const r = {
    store,
    core,
    settings: { adminRoles: ['admin'], revokeSessionsOnChange },
  } as unknown as Runtime;

  return { r, store, core };
}

const decide = (decision: ScopeDecision) => new Map([[SCOPE, decision]]);
const none = new Map<string, ScopeDecision>();

describe('removing a deleted account from a scope', () => {
  it('takes `missing` as done, without reading the member again', async () => {
    const { r, store, core } = runtime({ answer: 'missing' });

    await removeMemberships(r, GONE, none);

    expect(store.removeMember).toHaveBeenCalledTimes(1);
    expect(core.emit).not.toHaveBeenCalled();
  });

  it('stops at `last_admin`, on the first answer', async () => {
    const { r, store } = runtime({ answer: 'last_admin' });

    await expect(removeMemberships(r, GONE, none)).rejects.toThrow(
      'membership: the deleted account is the last admin of a scope',
    );

    expect(store.removeMember).toHaveBeenCalledTimes(1);
  });

  it('gives up on a role that keeps changing', async () => {
    const { r, store } = runtime({ answer: 'stale' });

    await expect(removeMemberships(r, GONE, none)).rejects.toThrow(
      "membership: a deleted account's role kept changing during its removal",
    );

    expect(store.removeMember).toHaveBeenCalledTimes(3);
  });
});

describe('transferring the deleted admin’s role', () => {
  const members = [member(GONE, 'admin'), member('heir')];
  const transfer = decide({ action: 'transfer', to: 'heir' });

  it('audits the heir’s new role', async () => {
    const { r, core } = runtime({ members });

    await removeMemberships(r, GONE, transfer);

    expect(core.emit).toHaveBeenNthCalledWith(
      1,
      {
        type: 'membership.role_changed',
        userId: GONE,
        data: {
          scope: SCOPE,
          target: 'heir',
          from: 'member',
          to: 'admin',
          via: 'account-deleted',
        },
      },
      undefined,
    );
  });

  it('gives nothing to an heir who left meanwhile', async () => {
    const { r, store } = runtime({ members, answer: 'last_admin' });

    // The heir is gone by the time `transfer` reads it: the guard returns
    // there, where reading the missing heir's role would throw a TypeError.
    store.findMember.mockResolvedValue(null);

    await expect(removeMemberships(r, GONE, transfer)).rejects.toThrow(
      'membership: the deleted account is the last admin of a scope',
    );

    expect(store.changeRole).not.toHaveBeenCalled();
  });
});

describe('deleting the scope with the account', () => {
  const erase = decide({ action: 'delete-scope' });
  const admin = member(GONE, 'admin');
  const x = member('x');
  const y = member('y');

  it.each([
    ['first', [admin, x, y]],
    ['between the others', [x, admin, y]],
    ['last', [x, y, admin]],
  ])('removes the deleted account after everyone else when it is listed %s', async (_at, list) => {
    const { r, store } = runtime({ members: list });

    await removeMemberships(r, GONE, erase);

    expect(store.removeMember.mock.calls.map(([input]) => input.userId)).toEqual(['x', 'y', GONE]);
  });

  it('turns the last-admin guard off', async () => {
    const { r, store } = runtime({ members: [admin] });

    await removeMemberships(r, GONE, erase);

    expect(store.removeMember).toHaveBeenCalledWith({
      scope: SCOPE,
      userId: GONE,
      from: 'admin',
      adminRoles: [],
    });
  });

  it('stops when a member’s role changed meanwhile', async () => {
    const { r } = runtime({ members: [admin, x], answer: 'stale' });

    await expect(removeMemberships(r, GONE, erase)).rejects.toThrow(
      'membership: a member changed role while its scope was deleted',
    );
  });

  it('signs out the other members only, naming the scope', async () => {
    const { r, core } = runtime({ members: [admin, x], revokeSessionsOnChange: true });

    await removeMemberships(r, GONE, erase);

    expect(core.revokeAllSessions.mock.calls).toEqual([['x', expect.anything(), { scope: SCOPE }]]);
  });

  it('signs nobody out unless the app asked for it', async () => {
    const { r, core } = runtime({ members: [admin, x] });

    await removeMemberships(r, GONE, erase);

    expect(core.revokeAllSessions).not.toHaveBeenCalled();
  });
});
