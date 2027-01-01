/**
 * UserStore conformance: exact (byte for byte) lookups by address, unique
 * violations returned as null, guarded writes
 * refusing deleted users and, for a store with `changeEmail`, an address
 * change that is a compare-and-set and keeps the address unique. For a store
 * with the disabled state (`findDisabled`, `disableAccount`,
 * `enableAccount`): a disable that is a compare-and-set keeping the first
 * state, read back at once, and the mint fence it serves, with sign-ins
 * racing a disable the way the core runs both. For a store with the pending
 * actions (`findPendingActions`, `addPendingAction`, `removePendingAction`):
 * each add and remove is one atomic step, concurrent writes of one account
 * never drop each other's action, and a user that is not live has none.
 *
 * Guide: Build, "Writing a store adapter".
 */
import assert from 'node:assert/strict';
import { cryptoRandom } from '../../crypto/random';
import { systemClock } from '../../ports/clock';
import { silentLogger } from '../../ports/logger';
import type { DisabledAccount, UserStore } from '../../ports/stores';
import { SessionManager } from '../../session/session-manager';
import type { NormalizedEmail } from '../../shared/email';
import { times, uniqueId, type ConformanceCase } from '../harness';
import { MemorySessionStore } from '../memory/session-store';

export interface UserStoreConformanceOptions {
  /** Soft-deletes a user, if the adapter supports soft deletion. */
  readonly softDelete?: (id: string) => Promise<void>;
  /**
   * Also run the tombstone cases of `deleteUser`: set for a store that can
   * soft-delete, and so keep a deleted row as a tombstone.
   */
  readonly tombstone?: boolean;
  /**
   * Writes the disabled state of a user with no reason stored (a NULL
   * reason column), as an app that closed the account outside the library
   * does. Set it for a store whose reason column is nullable: the cases then
   * prove such a row reads as reason `''` and that a compare-and-set from
   * `''` moves it.
   */
  readonly disableWithoutReason?: (id: string) => Promise<void>;
}

export function userStoreConformance(
  store: UserStore,
  options: UserStoreConformanceOptions = {},
): ConformanceCase[] {
  const email = () => `${uniqueId('person')}@example.com` as NormalizedEmail;

  const cases: ConformanceCase[] = [
    {
      name: 'creates a user and finds it with and without its credential',
      async run() {
        const address = email();
        const user = await store.create({ email: address, passwordHash: 'hash-1' });

        assert.ok(user);
        assert.equal(user.email, address);
        assert.equal(user.emailVerified, false);
        assert.deepEqual(await store.findById(user.id), user);
        assert.equal((await store.findCredentialByEmail(address))?.passwordHash, 'hash-1');
        assert.equal((await store.findCredentialById(user.id))?.passwordHash, 'hash-1');
        assert.equal(await store.findCredentialByEmail(email()), null);
        assert.equal(await store.findById(uniqueId('missing')), null);
      },
    },
    {
      name: 'creates a user without a password, for a sign-up through an identity provider',
      async run() {
        const address = email();
        const user = await store.create({ email: address, passwordHash: null });

        assert.ok(user);
        assert.equal(user.emailVerified, false);
        assert.equal((await store.findCredentialById(user.id))?.passwordHash, null);
        assert.equal((await store.findCredentialByEmail(address))?.passwordHash, null);
      },
    },
    {
      // A case- or accent-insensitive lookup (a database collation such as
      // MySQL's utf8mb4_0900_ai_ci) would hand one account to several
      // spellings, each with its own lockout and rate-limit keys. The core
      // refuses such a match too, but the store must not make it.
      name: 'different spellings must not match',
      async run() {
        const id = uniqueId('zoe');
        const address = `${id}@example.com` as NormalizedEmail;
        const user = await store.create({ email: address, passwordHash: 'h' });

        assert.ok(user);

        for (const spelling of [
          `${id.toUpperCase()}@example.com`,
          `${id}@EXAMPLE.COM`,
          `${id.replace('o', '\u00F3')}@example.com`,
          `${id.replace('o', '\u00F6')}@example.com`,
          `${id} @example.com`,
        ])
          assert.equal(
            await store.findCredentialByEmail(spelling as NormalizedEmail),
            null,
            `found ${address} under ${JSON.stringify(spelling)}`,
          );
      },
    },
    {
      name: 'returns null for a taken email, even under 20 concurrent creates',
      async run() {
        const address = email();

        assert.ok(await store.create({ email: address, passwordHash: 'h' }));
        assert.equal(await store.create({ email: address, passwordHash: 'h' }), null);
        const raced = email();
        const results = await times(20, () => store.create({ email: raced, passwordHash: 'h' }));

        assert.equal(results.filter(Boolean).length, 1);
      },
    },
    {
      name: 'sets a password hash only on an existing user',
      async run() {
        const user = await store.create({ email: email(), passwordHash: 'old' });

        assert.ok(user);
        assert.equal(await store.setPasswordHash(user.id, 'new'), true);
        assert.equal((await store.findCredentialById(user.id))?.passwordHash, 'new');
        assert.equal(await store.setPasswordHash(uniqueId('missing'), 'x'), false);
      },
    },
    {
      name: 'compare-and-set writes only while the hash is still the expected one, even under concurrency',
      async run() {
        const user = await store.create({ email: email(), passwordHash: 'v1' });

        assert.ok(user);
        assert.equal(await store.setPasswordHash(user.id, 'v2', { expected: 'stale' }), false);
        assert.equal((await store.findCredentialById(user.id))?.passwordHash, 'v1');

        const results = await times(10, (i) =>
          store.setPasswordHash(user.id, `next-${i}`, { expected: 'v1' }),
        );

        assert.equal(results.filter(Boolean).length, 1, 'exactly one compare-and-set may win');
      },
    },
    {
      name: 'compare-and-set on no password: null matches only a user without one',
      async run() {
        const user = await store.create({ email: email(), passwordHash: null });

        assert.ok(user);
        assert.equal(await store.setPasswordHash(user.id, 'v1', { expected: 'some-hash' }), false);
        assert.equal((await store.findCredentialById(user.id))?.passwordHash, null);
        assert.equal(await store.setPasswordHash(user.id, 'v1', { expected: null }), true);
        assert.equal((await store.findCredentialById(user.id))?.passwordHash, 'v1');
        assert.equal(await store.setPasswordHash(user.id, 'v2', { expected: null }), false);
        assert.equal((await store.findCredentialById(user.id))?.passwordHash, 'v1');
      },
    },
    {
      name: 'writes a password hash with `email` only while the stored email still equals it',
      async run() {
        const address = email();
        const user = await store.create({ email: address, passwordHash: null });

        assert.ok(user);

        assert.equal(
          await store.setPasswordHash(user.id, 'v1', { expected: null, email: email() }),
          false,
        );

        assert.equal((await store.findCredentialById(user.id))?.passwordHash, null);
        assert.equal(await store.setPasswordHash(user.id, 'v1', { email: email() }), false);

        assert.equal(
          await store.setPasswordHash(user.id, 'v1', { expected: null, email: address }),
          true,
        );

        assert.equal((await store.findCredentialById(user.id))?.passwordHash, 'v1');
      },
    },
    {
      name: 'marks the email verified only while it is still the same address',
      async run() {
        const address = email();
        const user = await store.create({ email: address, passwordHash: 'h' });

        assert.ok(user);
        assert.equal(await store.markEmailVerified(user.id, email()), false);
        assert.equal((await store.findById(user.id))?.emailVerified, false);
        assert.equal(await store.markEmailVerified(user.id, address), true);
        assert.equal((await store.findById(user.id))?.emailVerified, true);
      },
    },
  ];

  const changeEmail = store.changeEmail?.bind(store);

  if (changeEmail) {
    cases.push(
      {
        name: 'changes the email only from the expected address, marks it verified and can clear the password',
        async run() {
          const from = email();
          const user = await store.create({ email: from, passwordHash: 'h' });

          assert.ok(user);
          assert.equal(await changeEmail(user.id, { from: email(), to: email() }), 'stale');
          assert.equal(await changeEmail(uniqueId('missing'), { from, to: email() }), 'stale');

          const to = email();

          assert.equal(await changeEmail(user.id, { from, to }), 'changed');

          assert.deepEqual(await store.findById(user.id), {
            ...user,
            email: to,
            emailVerified: true,
          });

          assert.equal(await store.findCredentialByEmail(from), null);
          assert.equal((await store.findCredentialByEmail(to))?.passwordHash, 'h');
          assert.equal(await changeEmail(user.id, { from, to: email() }), 'stale');

          const back = email();

          assert.equal(
            await changeEmail(user.id, { from: to, to: back, clearPassword: true }),
            'changed',
          );

          assert.equal((await store.findCredentialById(user.id))?.passwordHash, null);
        },
      },
      {
        name: 'clears the password alone when the address stays the same',
        async run() {
          const address = email();
          const user = await store.create({ email: address, passwordHash: 'h' });

          assert.ok(user);

          assert.equal(
            await changeEmail(user.id, { from: address, to: address, clearPassword: true }),
            'changed',
          );

          assert.equal((await store.findCredentialById(user.id))?.passwordHash, null);
          assert.equal((await store.findById(user.id))?.email, address);
        },
      },
      {
        name: 'refuses a taken address as taken, and of 10 users racing for one address exactly one gets it',
        async run() {
          const taken = email();

          assert.ok(await store.create({ email: taken, passwordHash: 'h' }));
          const from = email();
          const user = await store.create({ email: from, passwordHash: 'h' });

          assert.ok(user);
          assert.equal(await changeEmail(user.id, { from, to: taken }), 'taken');
          assert.equal((await store.findById(user.id))?.email, from);

          const racers = await times(10, async () => {
            const address = email();
            const racer = await store.create({ email: address, passwordHash: 'h' });

            assert.ok(racer);

            return { id: racer.id, address };
          });

          const target = email();

          const results = await Promise.all(
            racers.map((r) => changeEmail(r.id, { from: r.address, to: target })),
          );

          assert.equal(results.filter((r) => r === 'changed').length, 1, 'exactly one may win');
          assert.equal(results.filter((r) => r === 'taken').length, 9);
        },
      },
    );
  }

  cases.push(...disabledStateCases(store, email, options));
  cases.push(...deletionCases(store, email, options));
  cases.push(...pendingActionCases(store, email, options));

  const softDelete = options.softDelete;

  if (softDelete) {
    cases.push({
      name: 'a soft-deleted user is not found and its guarded writes are refused',
      async run() {
        const address = email();
        const user = await store.create({ email: address, passwordHash: 'h' });

        assert.ok(user);
        await softDelete(user.id);
        assert.equal(await store.findCredentialByEmail(address), null);
        assert.equal(await store.findById(user.id), null);
        assert.equal(await store.setPasswordHash(user.id, 'new'), false);
        assert.equal(await store.markEmailVerified(user.id, address), false);

        if (changeEmail)
          assert.equal(await changeEmail(user.id, { from: address, to: email() }), 'stale');
      },
    });
  }

  return cases;
}

/** The disabled state cases, for a store that has it. */
function disabledStateCases(
  store: UserStore,
  email: () => NormalizedEmail,
  options: UserStoreConformanceOptions,
): ConformanceCase[] {
  if (!hasDisabledState(store)) return [];

  const find = (id: string) => store.findDisabled(id);
  const disable = (id: string, state: DisabledAccount) => store.disableAccount(id, state);
  const enable = (id: string) => store.enableAccount(id);

  const state = (reason: string, actor: string | null = 'admin_1'): DisabledAccount => ({
    // A whole millisecond a database timestamp holds exactly.
    disabledAt: Date.UTC(2026, 5, 1, 12, 0, 0, 123),
    reason,
    actor,
  });

  const cases: ConformanceCase[] = [
    {
      name: 'disables an account, reads the state back at once and enables it again',
      async run() {
        const address = email();
        const user = await store.create({ email: address, passwordHash: 'h' });

        assert.ok(user);
        assert.equal(await find(user.id), null);
        assert.equal(await disable(user.id, state('fraud_hold')), 'disabled');
        assert.deepEqual(await find(user.id), state('fraud_hold'));

        // Reads still find a disabled user: the flows refuse it themselves.
        assert.equal((await store.findById(user.id))?.id, user.id);
        assert.equal((await store.findCredentialByEmail(address))?.passwordHash, 'h');
        assert.equal((await store.findCredentialById(user.id))?.passwordHash, 'h');

        assert.equal(await enable(user.id), 'enabled');
        assert.equal(await find(user.id), null);
        assert.equal(await enable(user.id), 'already');

        assert.equal(await disable(user.id, state('dormant', null)), 'disabled');
        assert.deepEqual(await find(user.id), state('dormant', null));
      },
    },
    {
      name: 'a disable is a compare-and-set: of 10 concurrent disables exactly one writes, and the first state stays',
      async run() {
        const user = await store.create({ email: email(), passwordHash: 'h' });

        assert.ok(user);

        const results = await times(10, (i) => disable(user.id, state(`reason_${i}`)));

        assert.equal(results.filter((r) => r === 'disabled').length, 1, 'exactly one may write');
        assert.equal(results.filter((r) => r === 'already').length, 9);

        const winner = results.indexOf('disabled');

        assert.deepEqual(await find(user.id), state(`reason_${winner}`));
        assert.equal(await disable(user.id, state('later')), 'already');
        assert.equal((await find(user.id))?.reason, `reason_${winner}`);
      },
    },
    {
      name: 'a missing user is never disabled or enabled',
      async run() {
        const id = uniqueId('missing');

        assert.equal(await disable(id, state('banned')), 'missing');
        assert.equal(await enable(id), 'missing');
        assert.equal(await find(id), null);
      },
    },
    {
      name: 'the mint fence: a sign-in that read the account before disable gets no live session, under concurrency',
      async run() {
        await mintFence(store, email, find, disable);
      },
    },
  ];

  const softDelete = options.softDelete;

  if (softDelete)
    cases.push({
      name: 'a soft-deleted user is never disabled, and reads as not disabled',
      async run() {
        const user = await store.create({ email: email(), passwordHash: 'h' });

        assert.ok(user);
        assert.equal(await disable(user.id, state('banned')), 'disabled');
        await softDelete(user.id);
        assert.equal(await find(user.id), null);
        assert.equal(await enable(user.id), 'missing');
        assert.equal(await disable(user.id, state('banned')), 'missing');
      },
    });

  cases.push(...transitionCases(store, email, state, options));
  cases.push(...accountStateCases(store, email, state, options));

  return cases;
}

/** The `transitionDisabled` cases, for a store that has it. */
function transitionCases(
  store: DisablingUserStore,
  email: () => NormalizedEmail,
  state: (reason: string) => DisabledAccount,
  options: UserStoreConformanceOptions,
): ConformanceCase[] {
  const transition = store.transitionDisabled?.bind(store);

  if (!transition) return [];

  // A deletion state with its request id, and the state a compare-and-set expects.
  const held = (reason: string, ref: string): DisabledAccount => ({ ...state(reason), ref });
  const from = (reason: string, ref: string | null) => ({ reason, ref });

  const cases: ConformanceCase[] = [
    {
      name: 'moves the disabled state only from the state it names, a compare-and-set on the reason and request id',
      async run() {
        const user = await store.create({ email: email(), passwordHash: 'h' });

        assert.ok(user);

        // From open: only `null` matches.
        assert.equal(
          await transition(user.id, from('deletion_requested', 'r1'), held('deletion', 'r1')),
          'stale',
        );

        assert.equal(await store.findDisabled(user.id), null);
        assert.equal(await transition(user.id, null, held('deletion_requested', 'r1')), 'done');
        // The request id is stored and read back.
        assert.deepEqual(await store.findDisabled(user.id), held('deletion_requested', 'r1'));
        // From a state: only that reason with that id matches.
        assert.equal(await transition(user.id, null, held('deletion', 'r1')), 'stale');
        assert.equal(await transition(user.id, from('banned', null), null), 'stale');
        assert.equal(await transition(user.id, from('deletion_requested', null), null), 'stale');

        assert.equal(
          await transition(user.id, from('deletion_requested', 'r1'), held('deletion', 'r1')),
          'done',
        );

        assert.deepEqual(await store.findDisabled(user.id), held('deletion', 'r1'));
        // The old reason no longer matches, so a late cancel opens nothing.
        assert.equal(await transition(user.id, from('deletion_requested', 'r1'), null), 'stale');
        assert.equal((await store.findDisabled(user.id))?.reason, 'deletion');
        // To null: the account opens.
        assert.equal(await transition(user.id, from('deletion', 'r1'), null), 'done');
        assert.equal(await store.findDisabled(user.id), null);
        assert.equal(await transition(uniqueId('missing'), null, state('x')), 'missing');
      },
    },
    {
      name: 'a state of the right reason with another request id is stale, for a move and a clear',
      async run() {
        const user = await store.create({ email: email(), passwordHash: 'h' });
        const newer = held('deletion_requested', 'r-new');

        assert.ok(user);
        assert.equal(await transition(user.id, null, newer), 'done');

        // The old request's takeover and its cancel: neither touches the newer one.
        for (const to of [held('deletion', 'r-old'), null])
          assert.equal(await transition(user.id, from('deletion_requested', 'r-old'), to), 'stale');

        assert.deepEqual(await store.findDisabled(user.id), newer);
        assert.equal(await transition(user.id, from('deletion_requested', 'r-new'), null), 'done');
        assert.equal(await store.findDisabled(user.id), null);
      },
    },
    {
      name: 'disableAccount stores the request id; a clear drops it with the state',
      async run() {
        const user = await store.create({ email: email(), passwordHash: 'h' });

        assert.ok(user);

        assert.equal(
          await store.disableAccount(user.id, held('deletion_requested', 'r9')),
          'disabled',
        );

        assert.deepEqual(await store.findDisabled(user.id), held('deletion_requested', 'r9'));

        if (store.findAccountState)
          assert.deepEqual(
            (await store.findAccountState(user.id))?.disabled,
            held('deletion_requested', 'r9'),
          );

        assert.equal(await transition(user.id, from('deletion_requested', 'r9'), null), 'done');
        assert.equal(await store.disableAccount(user.id, state('banned')), 'disabled');
        assert.deepEqual(await store.findDisabled(user.id), state('banned'));
      },
    },
    {
      name: 'of 10 concurrent moves from one state exactly one is done',
      async run() {
        const user = await store.create({ email: email(), passwordHash: 'h' });

        assert.ok(user);
        assert.equal(await transition(user.id, null, held('deletion_requested', 'r1')), 'done');

        // Half take the state over, half clear it: one wins, the rest are stale.
        const results = await times(10, (i) =>
          transition(
            user.id,
            from('deletion_requested', 'r1'),
            i % 2 === 0 ? held('deletion', 'r1') : null,
          ),
        );

        assert.equal(results.filter((r) => r === 'done').length, 1, 'exactly one may move it');
        assert.equal(results.filter((r) => r === 'stale').length, 9);

        const winner = results.indexOf('done');

        assert.equal(
          (await store.findDisabled(user.id))?.reason ?? null,
          winner % 2 === 0 ? 'deletion' : null,
        );
      },
    },
  ];

  const softDelete = options.softDelete;

  if (softDelete)
    cases.push({
      name: 'a soft-deleted user is never moved',
      async run() {
        const user = await store.create({ email: email(), passwordHash: 'h' });

        assert.ok(user);
        await softDelete(user.id);
        assert.equal(await transition(user.id, null, state('deletion')), 'missing');
      },
    });

  const disableWithoutReason = options.disableWithoutReason;

  if (disableWithoutReason)
    cases.push({
      name: 'a state written with no reason and no request id reads as reason empty, and moves from it',
      async run() {
        const user = await store.create({ email: email(), passwordHash: 'h' });

        assert.ok(user);
        await disableWithoutReason(user.id);

        const read = await store.findDisabled(user.id);

        assert.ok(read);
        assert.equal(read.reason, '');
        assert.equal(read.ref, undefined);
        assert.equal((await store.findAccountState?.(user.id))?.disabled?.reason ?? '', '');
        assert.equal(await transition(user.id, from('deletion', null), null), 'stale');
        assert.equal(await transition(user.id, from('', 'r1'), null), 'stale');
        assert.equal(await transition(user.id, from('', null), held('deletion', 'r1')), 'done');
        assert.deepEqual(await store.findDisabled(user.id), held('deletion', 'r1'));

        const other = await store.create({ email: email(), passwordHash: 'h' });

        assert.ok(other);
        await disableWithoutReason(other.id);
        assert.equal(await transition(other.id, from('', null), null), 'done');
        assert.equal(await store.findDisabled(other.id), null);
      },
    });

  return cases;
}

/** The `findAccountState` cases, for a store that has it. */
function accountStateCases(
  store: DisablingUserStore,
  email: () => NormalizedEmail,
  state: (reason: string) => DisabledAccount,
  options: UserStoreConformanceOptions,
): ConformanceCase[] {
  const find = store.findAccountState?.bind(store);

  if (!find) return [];

  const cases: ConformanceCase[] = [
    {
      name: 'reads a live account state in one call, and null for a user that is not live',
      async run() {
        const user = await store.create({ email: email(), passwordHash: 'h' });

        assert.ok(user);

        // A store with the pending actions may put them in the state too.
        const withActions = async (disabled: DisabledAccount | null) => {
          const read = await find(user.id);

          return read?.pendingActions === undefined
            ? { disabled }
            : { disabled, pendingActions: [] };
        };

        assert.deepEqual(await find(user.id), await withActions(null));
        assert.equal(await store.disableAccount(user.id, state('banned')), 'disabled');
        assert.deepEqual(await find(user.id), await withActions(state('banned')));
        assert.equal(await find(uniqueId('missing')), null);

        if (!store.deleteUser) return;

        assert.equal(await store.deleteUser(user.id), 'deleted');
        assert.equal(await find(user.id), null);
      },
    },
  ];

  const softDelete = options.softDelete;

  if (softDelete)
    cases.push({
      name: 'reads null for a soft-deleted user',
      async run() {
        const user = await store.create({ email: email(), passwordHash: 'h' });

        assert.ok(user);
        await softDelete(user.id);
        assert.equal(await find(user.id), null);
      },
    });

  return cases;
}

/** The pending action cases, for a store that has all three methods. */
function pendingActionCases(
  store: UserStore,
  email: () => NormalizedEmail,
  options: UserStoreConformanceOptions,
): ConformanceCase[] {
  const find = store.findPendingActions?.bind(store);
  const add = store.addPendingAction?.bind(store);
  const remove = store.removePendingAction?.bind(store);

  if (!find || !add || !remove) return [];

  const fresh = async (): Promise<string> => {
    const user = await store.create({ email: email(), passwordHash: 'h' });

    assert.ok(user);

    return user.id;
  };

  /** The state read, when the store puts the actions there: it must agree with `find`. */
  const stateAgrees = async (id: string): Promise<void> => {
    const state = await store.findAccountState?.(id);

    if (state?.pendingActions !== undefined)
      assert.deepEqual([...state.pendingActions], [...((await find(id)) ?? [])]);
  };

  const cases: ConformanceCase[] = [
    {
      name: 'adds and removes pending actions, reads them sorted and each once, at once',
      async run() {
        const id = await fresh();

        assert.deepEqual(await find(id), []);
        assert.equal(await add(id, 'verify-email'), 'added');
        assert.equal(await add(id, 'accept-terms'), 'added');
        assert.equal(await add(id, 'accept-terms'), 'already');
        assert.deepEqual(await find(id), ['accept-terms', 'verify-email']);
        await stateAgrees(id);

        assert.equal(await remove(id, 'verify-email'), 'removed');
        assert.equal(await remove(id, 'verify-email'), 'already');
        assert.deepEqual(await find(id), ['accept-terms']);
        await stateAgrees(id);

        assert.equal(await remove(id, 'accept-terms'), 'removed');
        assert.deepEqual(await find(id), []);
        await stateAgrees(id);
      },
    },
    {
      name: 'a user that is not live has no pending actions and takes none',
      async run() {
        const missing = uniqueId('missing');

        assert.equal(await find(missing), null);
        assert.equal(await add(missing, 'accept-terms'), 'missing');
        assert.equal(await remove(missing, 'accept-terms'), 'missing');

        if (!store.deleteUser) return;

        const id = await fresh();

        assert.equal(await add(id, 'accept-terms'), 'added');
        assert.equal(await store.deleteUser(id), 'deleted');
        assert.equal(await find(id), null);
        assert.equal(await add(id, 'accept-terms'), 'missing');
        assert.equal(await remove(id, 'accept-terms'), 'missing');
      },
    },
    {
      name: 'of 10 concurrent adds of one action exactly one writes, and of 10 removes exactly one',
      async run() {
        const id = await fresh();

        const added = await times(10, () => add(id, 'change-password'));

        assert.equal(added.filter((r) => r === 'added').length, 1);
        assert.equal(added.filter((r) => r === 'already').length, 9);
        assert.deepEqual(await find(id), ['change-password']);

        const removed = await times(10, () => remove(id, 'change-password'));

        assert.equal(removed.filter((r) => r === 'removed').length, 1);
        assert.equal(removed.filter((r) => r === 'already').length, 9);
        assert.deepEqual(await find(id), []);
      },
    },
    {
      name: 'concurrent writes of different actions on one account never drop each other',
      async run() {
        const id = await fresh();
        const names = Array.from({ length: 8 }, (_, i) => `step-${i}`);

        assert.equal(await add(id, 'keep'), 'added');

        const added = await Promise.all(names.map((name) => add(id, name)));

        assert.deepEqual(
          added,
          names.map(() => 'added'),
        );

        assert.deepEqual(await find(id), [...names, 'keep'].sort());

        const removed = await Promise.all(names.map((name) => remove(id, name)));

        assert.deepEqual(
          removed,
          names.map(() => 'removed'),
        );

        assert.deepEqual(await find(id), ['keep']);
        await stateAgrees(id);
      },
    },
  ];

  const softDelete = options.softDelete;

  if (softDelete)
    cases.push({
      name: 'a soft-deleted user has no pending actions and takes none',
      async run() {
        const id = await fresh();

        assert.equal(await add(id, 'accept-terms'), 'added');
        await softDelete(id);
        assert.equal(await find(id), null);
        assert.equal(await add(id, 'verify-email'), 'missing');
        assert.equal(await remove(id, 'accept-terms'), 'missing');
      },
    });

  const deleteUser = store.deleteUser?.bind(store);

  if (options.tombstone && deleteUser)
    cases.push({
      name: 'a tombstone keeps no pending actions a read can find',
      async run() {
        const id = await fresh();
        const tombstone = uniqueId('tombstone').replace(/[^0-9a-z]/gu, '');

        assert.equal(await add(id, 'accept-terms'), 'added');

        assert.equal(
          await deleteUser(id, { tombstone: { email: tombstone, deletedAt: systemClock.now() } }),
          'deleted',
        );

        assert.equal(await find(id), null);
        assert.equal(await remove(id, 'accept-terms'), 'missing');
      },
    });

  return cases;
}

/** The `deleteUser` cases, for a store that has it. */
function deletionCases(
  store: UserStore,
  email: () => NormalizedEmail,
  options: UserStoreConformanceOptions,
): ConformanceCase[] {
  const deleteUser = store.deleteUser?.bind(store);

  if (!deleteUser) return [];

  const gone = async (id: string, address: NormalizedEmail) => {
    assert.equal(await store.findById(id), null);
    assert.equal(await store.findCredentialById(id), null);
    assert.equal(await store.findCredentialByEmail(address), null);
    assert.equal(await store.setPasswordHash(id, 'new'), false);
    assert.equal(await store.markEmailVerified(id, address), false);

    if (!hasDisabledState(store)) return;

    assert.equal(await store.findDisabled(id), null);

    assert.equal(
      await store.disableAccount(id, { disabledAt: systemClock.now(), reason: 'x', actor: null }),
      'missing',
    );
  };

  const cases: ConformanceCase[] = [
    {
      name: 'deletes a user: no read finds it, a repeat answers missing, the address is free',
      async run() {
        const address = email();
        const user = await store.create({ email: address, passwordHash: 'h' });

        assert.ok(user);
        assert.equal(await deleteUser(user.id), 'deleted');
        await gone(user.id, address);
        assert.equal(await deleteUser(user.id), 'missing');
        assert.equal(await deleteUser(uniqueId('missing')), 'missing');

        const again = await store.create({ email: address, passwordHash: 'h2' });

        assert.ok(again);
        assert.notEqual(again.id, user.id);
        assert.equal((await store.findCredentialByEmail(address))?.passwordHash, 'h2');
      },
    },
    {
      name: 'deletes one user only, and of 10 concurrent deletes exactly one answers deleted',
      async run() {
        const user = await store.create({ email: email(), passwordHash: 'h' });
        const other = await store.create({ email: email(), passwordHash: 'h' });

        assert.ok(user && other);

        const results = await times(10, () => deleteUser(user.id));

        assert.equal(results.filter((r) => r === 'deleted').length, 1, 'exactly one may delete');
        assert.equal(results.filter((r) => r === 'missing').length, 9);
        assert.equal((await store.findById(other.id))?.id, other.id);
      },
    },
  ];

  if (hasDisabledState(store))
    cases.push({
      // The order `auth.accounts.delete` runs: the state, the sessions
      // through the epoch, then the row. A crash before the row leaves the
      // account closed with no session; the repeat finds the state kept and
      // deletes the row.
      name: 'the erasure order: closed and sessionless before the row goes, then resumed',
      async run() {
        await erasureOrder(store, email, deleteUser);
      },
    });

  if (options.tombstone)
    cases.push({
      name: 'keeps a tombstone: no read finds it, the address is free, a repeat answers missing',
      async run() {
        const address = email();
        const user = await store.create({ email: address, passwordHash: 'h' });
        const tombstone = uniqueId('tombstone').replace(/[^0-9a-z]/gu, '');

        assert.ok(user);

        if (hasDisabledState(store))
          await store.disableAccount(user.id, {
            disabledAt: systemClock.now(),
            reason: 'deletion',
            actor: null,
          });

        assert.equal(
          await deleteUser(user.id, {
            tombstone: { email: tombstone, deletedAt: systemClock.now() },
          }),
          'deleted',
        );

        await gone(user.id, address);
        assert.equal(await store.findCredentialByEmail(tombstone as NormalizedEmail), null);

        assert.equal(
          await deleteUser(user.id, {
            tombstone: { email: tombstone, deletedAt: systemClock.now() },
          }),
          'missing',
        );

        assert.equal(await deleteUser(user.id), 'missing');
        assert.ok(await store.create({ email: address, passwordHash: 'h2' }));
      },
    });

  return cases;
}

/**
 * The erasure order on this store, each step the way the core runs it
 * (`auth.accounts.delete`): the disabled state, then every session through
 * the epoch, then (after a simulated crash, and on the repeat) the row.
 * The store's part: between the steps the account is closed and still
 * there, a sign-in read the way the core reads it gets nothing, and the
 * repeat finishes with the row gone. That the core runs the row last, and
 * only after every earlier step succeeded, is proven through `createAuth` in
 * `tests/flows/account-deletion.test.ts`.
 */
async function erasureOrder(
  store: DisablingUserStore,
  email: () => NormalizedEmail,
  deleteUser: NonNullable<UserStore['deleteUser']>,
): Promise<void> {
  const sessions = new MemorySessionStore();
  const manager = new SessionManager(sessions, {}, systemClock, cryptoRandom, silentLogger);
  const user = await store.create({ email: email(), passwordHash: 'h' });

  assert.ok(user);

  const signIn = async () => {
    const epoch = await manager.readEpoch(user.id);

    if (!(await store.findCredentialById(user.id))) return null;
    if (await store.findDisabled(user.id)) return null;

    return manager.mint({
      userId: user.id,
      attributes: {},
      rememberMe: false,
      persistentCookie: false,
      authenticatedAt: systemClock.now(),
      meta: { ip: '198.51.100.7' },
      epoch,
    });
  };

  const before = await signIn();

  assert.ok(before?.ok);

  const state = { disabledAt: systemClock.now(), reason: 'deletion', actor: 'conformance' };

  assert.equal(await store.disableAccount(user.id, state), 'disabled');
  await manager.revokeAll(user.id);

  // The crash: the row is still there, closed, and nothing signs in.
  assert.equal((await store.findById(user.id))?.id, user.id);
  assert.equal((await manager.validate(before.token)).ok, false);
  assert.equal(await signIn(), null);

  // The repeat: the state is kept, the epoch moves again, the row goes.
  assert.equal(await store.disableAccount(user.id, state), 'already');
  await manager.revokeAll(user.id);
  assert.equal(await deleteUser(user.id), 'deleted');
  assert.equal(await signIn(), null);
  assert.deepEqual(await sessions.listByUser(user.id), []);
}

/** A user store with the disabled state methods. */
type DisablingUserStore = UserStore &
  Required<Pick<UserStore, 'findDisabled' | 'disableAccount' | 'enableAccount'>>;

function hasDisabledState(store: UserStore): store is DisablingUserStore {
  return (
    typeof store.findDisabled === 'function' &&
    typeof store.disableAccount === 'function' &&
    typeof store.enableAccount === 'function'
  );
}

/** Sign-ins per round, racing one disable. */
const RACERS = 12;
const ROUNDS = 5;

/**
 * Sign-ins racing a disable on this store, each side the way the core runs
 * it (`createAuth` and `auth.accounts.disable`): a sign-in reads the epoch,
 * then the disabled state, and mints on the epoch it read; a disable writes
 * the state, then moves the epoch. The store's part is that a state written
 * is read at once, by every connection. The fence holds when no sign-in
 * holds a live session once the disable returned, every session left in
 * the store sits behind the user's epoch, and a sign-in after it is refused.
 *
 * This proves the store half only: the read order here is a copy of the
 * core's, not the core's own code (`src/testing` may not import `createAuth`,
 * and the layering rule stays as it is). That the core reads the epoch before
 * the disabled state, mints on that epoch and reads the state again after
 * admission is proven through `createAuth` in
 * `tests/flows/login-mint-fence.test.ts`, which fails when the mint no longer
 * runs on an epoch read before the last read of the disabled state, or when
 * the re-check after admission is removed.
 */
async function mintFence(
  store: UserStore,
  email: () => NormalizedEmail,
  find: (id: string) => Promise<DisabledAccount | null>,
  disable: (id: string, state: DisabledAccount) => Promise<unknown>,
): Promise<void> {
  const sessions = new MemorySessionStore();
  const manager = new SessionManager(sessions, {}, systemClock, cryptoRandom, silentLogger);

  const signIn = async (userId: string) => {
    const epoch = await manager.readEpoch(userId);

    if (await find(userId)) return null;

    return manager.mint({
      userId,
      attributes: {},
      rememberMe: false,
      persistentCookie: false,
      authenticatedAt: systemClock.now(),
      meta: { ip: '198.51.100.7' },
      epoch,
    });
  };

  for (let round = 0; round < ROUNDS; round++) {
    const user = await store.create({ email: email(), passwordHash: 'h' });

    assert.ok(user);

    const racing = times(RACERS, () => signIn(user.id));

    const disabling = (async () => {
      await disable(user.id, { disabledAt: systemClock.now(), reason: 'conformance', actor: null });
      await manager.revokeAll(user.id);
    })();

    const [results] = await Promise.all([racing, disabling]);
    const epoch = await sessions.getEpoch(user.id);

    for (const stored of await sessions.listByUser(user.id))
      assert.ok(stored.epoch < epoch, 'a session minted for a disabled account is on its epoch');

    for (const result of results)
      if (result?.ok)
        assert.equal(
          (await manager.validate(result.token)).ok,
          false,
          'a racing sign-in kept a live session',
        );

    assert.equal(await signIn(user.id), null, 'a sign-in after the disable was let in');
  }
}
