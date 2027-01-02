import { describe, expect, it } from 'vitest';

import {
  apiKeyStoreConformance,
  auditSinkConformance,
  counterStoreConformance,
  deviceCodeStoreConformance,
  manualClock,
  MemoryApiKeyStore,
  invitationStoreConformance,
  memoryStores,
  MemoryInvitationStore,
  MemoryProviderAccountStore,
  providerAccountStoreConformance,
  membershipStoreConformance,
  MemoryMembershipStore,
  MemorySessionStore,
  runConformance,
  sessionStoreConformance,
  tokenStoreConformance,
  twoFactorStoreConformance,
  MemoryTwoFactorStore,
  recordingAudit,
  userStoreConformance,
} from '../src/testing';

// The in-memory stores must meet the same bar as a real adapter. Time moves on
// a manual clock, so the TTL cases run instantly. The clock starts at the real
// time because the sample records carry Date.now() timestamps.
const clock = manualClock(Date.now());
const stores = memoryStores(clock);
const context = { advanceTime: async (ms: number) => clock.advance(ms) };
const api = { describe, it };

runConformance('memory session store', sessionStoreConformance(stores.sessions, context), api);
runConformance('memory token store', tokenStoreConformance(stores.tokens), api);
runConformance('memory device-code store', deviceCodeStoreConformance(stores.tokens), api);
runConformance('memory counter store', counterStoreConformance(stores.counters, context), api);

runConformance(
  'memory user store',
  userStoreConformance(stores.users, {
    softDelete: (id) => stores.users.softDelete(id),
    tombstone: true,
  }),
  api,
);

runConformance(
  'memory two-factor store',
  twoFactorStoreConformance(new MemoryTwoFactorStore()),
  api,
);

runConformance(
  'memory membership store',
  membershipStoreConformance(new MemoryMembershipStore()),
  api,
);

runConformance(
  'memory invitation store',
  invitationStoreConformance(new MemoryInvitationStore(), context),
  api,
);

runConformance(
  'memory provider account store',
  providerAccountStoreConformance(new MemoryProviderAccountStore()),
  api,
);

runConformance('memory api key store', apiKeyStoreConformance(new MemoryApiKeyStore()), api);

runConformance('recording audit sink', auditSinkConformance(recordingAudit({ clock })), api);

describe('audit sink conformance for a sink that only writes', () => {
  it('has no cases: the read back is optional', () => {
    expect(auditSinkConformance({ emit: async () => {} })).toEqual([]);
  });
});

describe('conformance for a store written before the export lists', () => {
  // Each list an export reads is optional: a store without it skips its case.
  const names = (cases: readonly { name: string }[]) => cases.map((c) => c.name);

  it('runs no trusted device list case for a two-factor store without listTrustedDevices', () => {
    const store = new MemoryTwoFactorStore();
    const all = names(twoFactorStoreConformance(store));

    Object.assign(store, { listTrustedDevices: undefined });

    const left = names(twoFactorStoreConformance(store));

    expect(all.filter((name) => !left.includes(name))).toEqual([
      "lists every trusted device of a user, each field as stored, and nobody else's",
    ]);
  });

  it('runs no invitation list case for a store without either list', () => {
    const listing =
      'lists every invitation an inviter sent and every one to an address, in every scope, and nobody else';

    for (const method of ['listByInviter', 'listByEmail']) {
      const store = new MemoryInvitationStore();

      expect(names(invitationStoreConformance(store, context))).toContain(listing);

      Object.assign(store, { [method]: undefined });

      expect(names(invitationStoreConformance(store, context))).not.toContain(listing);
    }
  });
});

describe('session store conformance for a delete that reports nothing', () => {
  // A store on the older contract: delete removes but answers nothing.
  const silent = new MemorySessionStore(clock);
  const remove = silent.delete.bind(silent);

  silent.delete = async (userId: string, ids: readonly string[]) => {
    await remove(userId, ids);

    return undefined as never;
  };

  const deleteCase = (name: string) => name.startsWith('delete reports the ids it removed');

  it('fails the delete cases with a message naming the opt-out', async () => {
    const found = sessionStoreConformance(silent, context).find((c) => deleteCase(c.name));

    await expect(found?.run()).rejects.toThrow(/deleteReportsRemoved: false/u);
  });

  it('lists them as skipped when the store opts out', async () => {
    const cases = sessionStoreConformance(silent, { ...context, deleteReportsRemoved: false });

    const skipped = cases.filter((c) =>
      c.name.endsWith('(skipped: deleteReportsRemoved is false)'),
    );

    expect(skipped).toHaveLength(4);

    for (const c of skipped) await c.run();
  });
});
