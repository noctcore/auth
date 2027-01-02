/**
 * InvitationStore conformance: the properties the invitations plugin relies
 * on. An invitation is spent exactly once, even by many concurrent accepts,
 * one scope and address hold at most one live invitation, also under
 * concurrent creates, and revoking or spending one frees the address again.
 *
 * Guide: Build, "Writing a store adapter".
 */
import assert from 'node:assert/strict';
import { systemClock } from '../../ports/clock';
import type { InvitationStore, StoredInvitation } from '../../ports/invitations';
import {
  advance,
  times,
  uniqueId,
  type ConformanceCase,
  type ConformanceContext,
} from '../harness';

function invitation(overrides: Partial<StoredInvitation> = {}): StoredInvitation {
  const now = systemClock.now();

  return {
    id: uniqueId('inv'),
    hash: uniqueId('hash'),
    scope: uniqueId('scope'),
    email: `${uniqueId('user')}@example.com`,
    inviterId: uniqueId('inviter'),
    payload: { role: 'member' },
    createdAt: now,
    expiresAt: now + 60_000,
    ...overrides,
  };
}

export function invitationStoreConformance(
  store: InvitationStore,
  context: ConformanceContext = {},
): ConformanceCase[] {
  const wait = advance(context);

  const cases: ConformanceCase[] = [
    {
      name: 'creates an invitation, finds it by hash and lists it in its scope only',
      async run() {
        const stored = invitation();

        assert.equal(await store.findByHash(stored.hash), null);
        assert.equal(await store.create(stored, stored.createdAt), true);
        assert.deepEqual(await store.findByHash(stored.hash), stored);
        assert.deepEqual(await store.listByScope(stored.scope, stored.createdAt), [stored]);
        assert.deepEqual(await store.listByScope(uniqueId('scope'), stored.createdAt), []);
      },
    },
    {
      name: 'refuses a second live invitation for the same scope and address, not for another scope',
      async run() {
        const first = invitation();
        const again = invitation({ scope: first.scope, email: first.email });
        const elsewhere = invitation({ email: first.email });

        assert.equal(await store.create(first, first.createdAt), true);
        assert.equal(await store.create(again, first.createdAt), false);
        assert.equal(await store.findByHash(again.hash), null);
        assert.equal(await store.create(elsewhere, first.createdAt), true);
      },
    },
    {
      name: 'replaces an expired invitation for the same scope and address, and lists only live ones',
      async run() {
        const now = systemClock.now();
        const old = invitation({ createdAt: now, expiresAt: now + 100 });
        const fresh = invitation({ scope: old.scope, email: old.email, expiresAt: now + 60_000 });

        assert.equal(await store.create(old, now), true);
        assert.deepEqual(await store.listByScope(old.scope, old.expiresAt), []);
        await wait(150);
        assert.equal(await store.create(fresh, old.expiresAt + 1), true);
        assert.deepEqual(await store.listByScope(old.scope, old.expiresAt + 1), [fresh]);
      },
    },
    {
      name: 'consumes an invitation once, and frees its address for a new one',
      async run() {
        const stored = invitation();

        await store.create(stored, stored.createdAt);
        assert.deepEqual(await store.consume(stored.hash), stored);
        assert.equal(await store.consume(stored.hash), null);
        assert.equal(await store.findByHash(stored.hash), null);
        assert.deepEqual(await store.listByScope(stored.scope, stored.createdAt), []);

        const next = invitation({ scope: stored.scope, email: stored.email });

        assert.equal(await store.create(next, stored.createdAt), true);
      },
    },
    {
      name: 'gives an invitation to exactly one of many concurrent consumers',
      async run() {
        const stored = invitation();

        await store.create(stored, stored.createdAt);

        const results = await times(20, () => store.consume(stored.hash));

        assert.equal(results.filter((r) => r !== null).length, 1);
      },
    },
    {
      name: 'creates at most one of many concurrent invitations for one scope and address',
      async run() {
        const first = invitation();

        const all = Array.from({ length: 10 }, () =>
          invitation({ scope: first.scope, email: first.email }),
        );

        const created = await Promise.all(all.map((i) => store.create(i, first.createdAt)));

        assert.equal(created.filter(Boolean).length, 1);
        assert.equal((await store.listByScope(first.scope, first.createdAt)).length, 1);
      },
    },
    {
      name: 'revokes an invitation by id only within its own scope',
      async run() {
        const stored = invitation();

        await store.create(stored, stored.createdAt);
        assert.equal(await store.revoke(uniqueId('scope'), stored.id), false);
        assert.equal(await store.revoke(stored.scope, uniqueId('inv')), false);
        assert.equal(await store.revoke(stored.scope, stored.id), true);
        assert.equal(await store.findByHash(stored.hash), null);
        assert.equal(await store.revoke(stored.scope, stored.id), false);

        const next = invitation({ scope: stored.scope, email: stored.email });

        assert.equal(await store.create(next, stored.createdAt), true);
      },
    },
    {
      name: "deletes every invitation of one inviter and nobody else's",
      async run() {
        const inviterId = uniqueId('inviter');
        const first = invitation({ inviterId });
        const mine = [first, invitation({ inviterId })];
        const theirs = invitation();

        for (const stored of [...mine, theirs]) await store.create(stored, stored.createdAt);

        await store.deleteByInviter(inviterId);

        for (const stored of mine) assert.equal(await store.findByHash(stored.hash), null);

        assert.deepEqual(await store.findByHash(theirs.hash), theirs);

        const again = invitation({ scope: first.scope, email: first.email });

        assert.equal(await store.create(again, again.createdAt), true);
      },
    },
    {
      name: "with a scope, deletes only the inviter's invitations to that scope",
      async run() {
        const inviterId = uniqueId('inviter');
        const here = invitation({ inviterId });
        const elsewhere = invitation({ inviterId, scope: uniqueId('scope') });
        const theirs = invitation({ scope: here.scope });

        for (const stored of [here, elsewhere, theirs])
          await store.create(stored, stored.createdAt);

        await store.deleteByInviter(inviterId, here.scope);

        assert.equal(await store.findByHash(here.hash), null);
        assert.deepEqual(await store.findByHash(elsewhere.hash), elsewhere);
        assert.deepEqual(await store.findByHash(theirs.hash), theirs);

        // The inviter's index still finds what is left.
        await store.deleteByInviter(inviterId);

        assert.equal(await store.findByHash(elsewhere.hash), null);
      },
    },
  ];

  const deleteByEmail = store.deleteByEmail?.bind(store);

  if (deleteByEmail)
    cases.push({
      name: 'deletes every invitation to an address, in every scope, and none to another',
      async run() {
        const email = `${uniqueId('user')}@example.com`;
        const here = invitation({ email });
        const elsewhere = invitation({ email });
        const theirs = invitation({ scope: here.scope });

        for (const stored of [here, elsewhere, theirs])
          assert.equal(await store.create(stored, stored.createdAt), true);

        await deleteByEmail(email);

        assert.equal(await store.findByHash(here.hash), null);
        assert.equal(await store.findByHash(elsewhere.hash), null);
        assert.deepEqual(await store.findByHash(theirs.hash), theirs);
        assert.deepEqual(await store.listByScope(here.scope, here.createdAt), [theirs]);

        // A repeat finds nothing and throws nothing; the address can be invited again.
        await deleteByEmail(email);

        const again = invitation({ email, scope: here.scope });

        assert.equal(await store.create(again, again.createdAt), true);
      },
    });

  const listByInviter = store.listByInviter?.bind(store);
  const listByEmail = store.listByEmail?.bind(store);

  if (listByInviter && listByEmail)
    cases.push({
      name: 'lists every invitation an inviter sent and every one to an address, in every scope, and nobody else',
      async run() {
        const inviterId = uniqueId('inviter');
        const email = `${uniqueId('user')}@example.com`;
        const sent = invitation({ inviterId });
        const sentElsewhere = invitation({ inviterId, payload: {} });
        const toAddress = invitation({ email });
        const toAddressElsewhere = invitation({ email, payload: {} });
        const unrelated = invitation();

        assert.deepEqual(await listByInviter(inviterId), []);
        assert.deepEqual(await listByEmail(email), []);

        for (const stored of [sent, sentElsewhere, toAddress, toAddressElsewhere, unrelated])
          assert.equal(await store.create(stored, stored.createdAt), true);

        assert.deepEqual(sortById(await listByInviter(inviterId)), sortById([sent, sentElsewhere]));

        assert.deepEqual(
          sortById(await listByEmail(email)),
          sortById([toAddress, toAddressElsewhere]),
        );

        // The address matches exactly: another spelling is another address.
        assert.deepEqual(await listByEmail(email.toUpperCase()), []);
      },
    });

  return cases;
}

function sortById(list: readonly StoredInvitation[]): StoredInvitation[] {
  return [...list].sort((a, b) => a.id.localeCompare(b.id));
}
