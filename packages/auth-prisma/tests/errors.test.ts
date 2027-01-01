// How the Prisma stores map database errors: a unique violation or a missing
// row becomes a result, anything else is rethrown so an outage is never read
// as "no such token" or "address taken".
import { describe, expect, it, vi } from 'vitest';
import type { NormalizedEmail } from '@noctcore/auth';
import {
  PrismaApiKeyStore,
  PrismaInvitationStore,
  PrismaMembershipStore,
  PrismaProviderAccountStore,
  PrismaTokenStore,
  PrismaTwoFactorStore,
  PrismaUserStore,
} from '../src';

const prismaError = (code: string) => Object.assign(new Error(code), { code });
const outage = new Error('connection refused');

const token = {
  purpose: 'reset',
  userId: 'u1',
  hash: 'h'.repeat(64),
  expiresAt: Date.UTC(2026, 0, 1),
  attempts: 0,
  data: {},
};

function delegate(overrides: Record<string, (...args: unknown[]) => Promise<unknown>>) {
  return overrides as never;
}

describe('PrismaTokenStore errors', () => {
  it('retries a put once when a concurrent first put won the insert', async () => {
    let calls = 0;

    const store = new PrismaTokenStore(
      delegate({
        upsert: async () => {
          calls++;

          if (calls === 1) throw prismaError('P2002');

          return {};
        },
      }),
    );

    await store.put(token);
    expect(calls).toBe(2);
  });

  it('rethrows any other error from a put, a consume, an attempt increment or an extend', async () => {
    const failing = async () => {
      throw outage;
    };

    const store = new PrismaTokenStore(
      delegate({ upsert: failing, delete: failing, update: failing }),
    );

    await expect(store.put(token)).rejects.toBe(outage);
    await expect(store.consume('reset', token.hash)).rejects.toBe(outage);
    await expect(store.incrementAttempts('reset', 'u1', 5)).rejects.toBe(outage);
    await expect(store.incrementAttemptsByHash('reset', token.hash, 5)).rejects.toBe(outage);
    await expect(store.extendExpiry('reset', token.hash, 1, 0)).rejects.toBe(outage);
  });

  it('reads a missing row on consume and on an exhausted increment as null, and on an extend as false', async () => {
    const missing = async () => {
      throw prismaError('P2025');
    };

    const store = new PrismaTokenStore(delegate({ delete: missing, update: missing }));

    expect(await store.consume('reset', token.hash)).toBeNull();
    expect(await store.incrementAttempts('reset', 'u1', 5)).toBeNull();
    expect(await store.incrementAttemptsByHash('reset', token.hash, 5)).toBeNull();
    expect(await store.extendExpiry('reset', token.hash, 1, 0)).toBe(false);
  });

  it('reads token data that is not an object as empty', async () => {
    const row = { ...token, expiresAt: new Date(token.expiresAt), data: ['not', 'a', 'map'] };
    const store = new PrismaTokenStore(delegate({ findUnique: async () => row }));

    expect((await store.find('reset', token.hash))?.data).toEqual({});
  });
});

describe('PrismaUserStore errors', () => {
  const email = 'ada@example.com' as NormalizedEmail;

  it("keeps Prisma's message, which prints the new hash, out of a failed sign-up insert", async () => {
    const hash = 'argon2id$secret-sign-up-hash';

    const printing = (name: string, code?: string) =>
      Object.assign(new Error(`Invalid invocation: data: { passwordHash: "${hash}" }`), {
        name,
        ...(code ? { code } : {}),
      });

    // A known error from the bulk insert, and a validation error from create
    // after the bulk insert was refused as invalid.
    const bulk = new PrismaUserStore({
      delegate: delegate({
        createManyAndReturn: async () => {
          throw printing('PrismaClientKnownRequestError', 'P2000');
        },
      }),
    });

    const single = new PrismaUserStore({
      delegate: delegate({
        createManyAndReturn: async () => {
          throw printing('PrismaClientValidationError');
        },
        create: async () => {
          throw printing('PrismaClientValidationError');
        },
      }),
    });

    for (const store of [bulk, single]) {
      const error: unknown = await store
        .create({ email, passwordHash: hash })
        .catch((caught: unknown) => caught);

      expect(error).toMatchObject({ name: 'PrismaUserStoreError' });
      expect((error as Error).message).toContain('insert');
      expect(`${(error as Error).message} ${String((error as Error).stack)}`).not.toContain(hash);
      expect(JSON.stringify(error)).not.toContain(hash);
    }
  });

  it('answers null for a taken address and rethrows anything else', async () => {
    const taken = new PrismaUserStore({
      delegate: delegate({
        create: async () => {
          throw prismaError('P2002');
        },
      }),
    });

    const down = new PrismaUserStore({
      delegate: delegate({
        create: async () => {
          throw outage;
        },
      }),
    });

    expect(await taken.create({ email, passwordHash: 'x' })).toBeNull();
    await expect(down.create({ email, passwordHash: 'x' })).rejects.toBe(outage);
  });

  it('inserts with skipDuplicates when the delegate has createManyAndReturn, and never calls create', async () => {
    const seen: unknown[] = [];
    const row = { id: 'u1', email, emailVerified: false };
    let rows: unknown[] = [row];

    const store = new PrismaUserStore({
      delegate: delegate({
        create: async () => {
          throw new Error('create must not be called');
        },
        createManyAndReturn: async (args) => (seen.push(args), rows),
      }),
      createData: () => ({ tenant: 't1' }),
    });

    expect(await store.create({ email, passwordHash: 'x' })).toEqual(row);

    expect(seen).toEqual([
      {
        data: [{ tenant: 't1', email, passwordHash: 'x' }],
        skipDuplicates: true,
        select: { id: true, email: true, emailVerified: true },
      },
    ]);

    // A taken address: the insert skips the duplicate and returns no row.
    rows = [];
    expect(await store.create({ email, passwordHash: 'x' })).toBeNull();

    const down = new PrismaUserStore({
      delegate: delegate({
        createManyAndReturn: async () => {
          throw outage;
        },
      }),
    });

    await expect(down.create({ email, passwordHash: 'x' })).rejects.toBe(outage);
  });

  it.each<[string, () => void]>([
    [
      'throws',
      () => {
        throw new Error('log sink down');
      },
    ],
    // Typed to return nothing, but an async logger type-checks too.
    ['rejects', (() => Promise.reject(new Error('log sink down'))) as () => void],
  ])('signs up through create when the logger told of the refusal %s', async (_how, fail) => {
    const unhandled = vi.fn();
    const row = { id: 'u1', email, emailVerified: false };
    let warned = 0;

    const store = new PrismaUserStore({
      // Not a spy: it would handle the promise it returns.
      logger: {
        warn: () => {
          warned++;

          return fail();
        },
      },
      delegate: delegate({
        createManyAndReturn: async () => {
          throw Object.assign(new Error('refused'), { name: 'PrismaClientValidationError' });
        },
        create: async () => row,
      }),
    });

    process.on('unhandledRejection', unhandled);

    try {
      expect(await store.create({ email, passwordHash: 'x' })).toEqual(row);
      await new Promise((resolve) => setTimeout(resolve, 0));
    } finally {
      process.off('unhandledRejection', unhandled);
    }

    expect(warned).toBe(1);
    expect(unhandled).not.toHaveBeenCalled();
  });

  it('falls back to create for good once Prisma refuses the bulk insert as invalid', async () => {
    const refusal = Object.assign(new Error('Unknown argument `skipDuplicates`.'), {
      name: 'PrismaClientValidationError',
    });

    const row = { id: 'u1', email, emailVerified: false };
    let bulk = 0;
    let creates = 0;
    let taken = false;

    const warnings: string[] = [];

    const store = new PrismaUserStore({
      logger: { warn: (message) => void warnings.push(message) },
      delegate: delegate({
        createManyAndReturn: async () => {
          bulk++;

          throw refusal;
        },
        create: async () => {
          creates++;

          if (taken) throw prismaError('P2002');

          return row;
        },
      }),
    });

    expect(await store.create({ email, passwordHash: 'x' })).toEqual(row);
    taken = true;
    expect(await store.create({ email, passwordHash: 'x' })).toBeNull();

    // Refused once, remembered: the second sign-up went straight to create.
    expect(bulk).toBe(1);
    expect(creates).toBe(2);

    expect(warnings).toEqual([
      'Prisma user store: the skipped insert was refused, so sign-up uses create from now on',
    ]);

    // Any other error from the bulk insert is not a refusal.
    const named = Object.assign(new Error('down'), { name: 'PrismaClientKnownRequestError' });

    const down = new PrismaUserStore({
      delegate: delegate({
        createManyAndReturn: async () => {
          throw named;
        },
        create: async () => {
          throw new Error('create must not be called');
        },
      }),
    });

    // Rethrown (without Prisma's message), and never turned into a fallback to create.
    for (let i = 0; i < 2; i++)
      await expect(down.create({ email, passwordHash: 'x' })).rejects.toMatchObject({
        name: 'PrismaUserStoreError',
      });
  });

  it('answers taken for an email change to a taken address and rethrows anything else', async () => {
    const change = { from: email, to: 'grace@example.com' as NormalizedEmail };

    const taken = new PrismaUserStore({
      delegate: delegate({
        updateMany: async () => {
          throw prismaError('P2002');
        },
      }),
    });

    const down = new PrismaUserStore({
      delegate: delegate({
        updateMany: async () => {
          throw outage;
        },
      }),
    });

    expect(await taken.changeEmail('u1', change)).toBe('taken');
    await expect(down.changeEmail('u1', change)).rejects.toBe(outage);
  });

  it('deletes a user: needs deleteMany, a tombstone needs deletedAt, and a refusal keeps the Prisma message out', async () => {
    const noDelete = new PrismaUserStore({ delegate: delegate({}) });

    expect(noDelete.deleteUserProblem({ tombstone: false })).toMatch(
      /deleteUser needs a delegate with deleteMany/u,
    );

    expect(noDelete.deleteUserProblem({ tombstone: true })).toBeNull();

    await expect(noDelete.deleteUser('u1')).rejects.toThrow(
      /deleteUser needs a delegate with deleteMany/u,
    );

    let writes = 0;

    const noColumn = new PrismaUserStore({
      delegate: delegate({
        updateMany: async () => ({ count: ++writes }),
        deleteMany: async () => ({ count: 1 }),
      }),
      fields: { deletedAt: null },
    });

    expect(noColumn.deleteUserProblem({ tombstone: true })).toMatch(
      /a tombstone needs the deletedAt column/u,
    );

    expect(noColumn.deleteUserProblem({ tombstone: false })).toBeNull();

    await expect(
      noColumn.deleteUser('u1', { tombstone: { email: 'x', deletedAt: 1 } }),
    ).rejects.toThrow(/a tombstone needs the deletedAt column/u);

    expect(writes).toBe(0);

    const refused = new PrismaUserStore({
      delegate: delegate({
        deleteMany: async () => {
          throw Object.assign(new Error(`Invalid invocation: where: { email: "${email}" }`), {
            name: 'PrismaClientKnownRequestError',
            code: 'P2003',
          });
        },
      }),
    });

    const error: unknown = await refused.deleteUser('u1').catch((caught: unknown) => caught);

    expect(error).toMatchObject({ name: 'PrismaUserStoreError', code: 'P2003' });
    expect((error as Error).message).toContain('user delete');
    expect((error as Error).message).not.toContain(email);
  });
});

describe('PrismaUserStore account deletion state', () => {
  const columns = { disabledAt: 'disabledAt', disabledRef: 'disabledRef' } as const;

  it('stamps a tombstone with the time the core passes, not its own clock', async () => {
    const calls: { data: Record<string, unknown> }[] = [];

    const store = new PrismaUserStore({
      delegate: delegate({
        updateMany: async (args: unknown) => {
          calls.push(args as { data: Record<string, unknown> });

          return { count: 1 };
        },
      }),
      fields: columns,
    });

    expect(await store.deleteUser('u1', { tombstone: { email: 'x', deletedAt: 1234 } })).toBe(
      'deleted',
    );

    expect(calls[0]?.data['deletedAt']).toEqual(new Date(1234));

    expect(calls[0]?.data).toMatchObject({
      disabledAt: null,
      disabledReason: null,
      disabledRef: null,
    });
  });

  it('moves the disabled state as a compare-and-set on the reason and request id', async () => {
    const wheres: Record<string, unknown>[] = [];
    let count = 1;
    let found: unknown = { id: 'u1' };

    const store = new PrismaUserStore({
      delegate: delegate({
        updateMany: async (args: unknown) => {
          wheres.push((args as { where: Record<string, unknown> }).where);

          return { count };
        },
        findFirst: async () => found,
      }),
      fields: columns,
    });

    const to = { disabledAt: 5, reason: 'deletion', actor: null, ref: 'r1' };

    expect(
      await store.transitionDisabled?.('u1', { reason: 'deletion_requested', ref: 'r1' }, to),
    ).toBe('done');

    // The reason and the request id; the time is not compared.
    expect(wheres[0]).toEqual({
      id: 'u1',
      disabledAt: { not: null },
      disabledReason: 'deletion_requested',
      disabledRef: 'r1',
      deletedAt: null,
    });

    expect(await store.transitionDisabled?.('u1', null, null)).toBe('done');
    expect(wheres[1]).toMatchObject({ id: 'u1', disabledAt: null });

    // A reason read as '' may be a NULL column (a row closed outside the library).
    expect(await store.transitionDisabled?.('u1', { reason: '', ref: null }, null)).toBe('done');

    expect(wheres[2]).toMatchObject({
      OR: [{ disabledReason: '' }, { disabledReason: null }],
      disabledRef: null,
    });

    count = 0;
    expect(await store.transitionDisabled?.('u1', null, to)).toBe('stale');
    found = null;
    expect(await store.transitionDisabled?.('u1', null, to)).toBe('missing');
  });

  it('moves no state without fields.disabledRef: the deletion flows need the request id', () => {
    const store = new PrismaUserStore({
      delegate: delegate({}),
      fields: { disabledAt: 'disabledAt' },
    });

    expect(store.findDisabled).toBeTypeOf('function');
    expect(store.transitionDisabled).toBeUndefined();
  });

  it('reads the account state in one read: null for no live user', async () => {
    let row: unknown = { id: 'u1', disabledAt: null, disabledReason: null, disabledBy: null };

    const store = new PrismaUserStore({
      delegate: delegate({ findFirst: async () => row }),
      fields: columns,
    });

    expect(await store.findAccountState?.('u1')).toEqual({ disabled: null });

    row = { id: 'u1', disabledAt: new Date(7), disabledReason: null, disabledBy: 'admin' };

    expect(await store.findAccountState?.('u1')).toEqual({
      disabled: { disabledAt: 7, reason: '', actor: 'admin' },
    });

    row = null;
    expect(await store.findAccountState?.('u1')).toBeNull();
    expect(new PrismaUserStore({ delegate: delegate({}) }).findAccountState).toBeUndefined();
  });
});

describe('PrismaUserStore pending actions', () => {
  const fields = { disabledAt: 'disabledAt', pendingActions: 'pendingActions' } as const;

  /** A user row whose `pendingActions` a write moves, with every call it got. */
  function actionRow(initial: string | null) {
    const state = { stored: initial as string | null, live: true };
    const writes: { where: Record<string, unknown>; data: Record<string, unknown> }[] = [];

    const store = new PrismaUserStore({
      delegate: delegate({
        findFirst: async () => {
          return state.live
            ? {
                id: 'u1',
                pendingActions: state.stored,
                disabledAt: null,
                disabledReason: null,
                disabledBy: null,
              }
            : null;
        },
        updateMany: async (args: unknown) => {
          const call = args as { where: Record<string, unknown>; data: Record<string, unknown> };

          writes.push(call);

          if ('pendingActions' in call.where && call.where['pendingActions'] !== state.stored)
            return { count: 0 };

          state.stored = call.data['pendingActions'] as string | null;

          return { count: 1 };
        },
      }),
      fields,
    });

    return { store, state, writes };
  }

  it('has none without fields.pendingActions, and then never reads or clears the column', async () => {
    const writes: Record<string, unknown>[] = [];

    const store = new PrismaUserStore({
      delegate: delegate({
        findFirst: async () => ({
          id: 'u1',
          disabledAt: null,
          disabledReason: null,
          disabledBy: null,
        }),
        updateMany: async (args: unknown) => {
          writes.push((args as { data: Record<string, unknown> }).data);

          return { count: 1 };
        },
      }),
      fields: { disabledAt: 'disabledAt' },
    });

    expect(store.findPendingActions).toBeUndefined();
    expect(store.addPendingAction).toBeUndefined();
    expect(store.removePendingAction).toBeUndefined();
    expect(await store.findAccountState?.('u1')).toEqual({ disabled: null });

    await store.deleteUser('u1', { tombstone: { email: 'x', deletedAt: 1 } });
    expect(writes[0]).not.toHaveProperty('pendingActions');
  });

  it('writes a compare-and-set on the value it read, sorted, and null once none is left', async () => {
    const { store, state, writes } = actionRow('verify-email');

    expect(await store.addPendingAction?.('u1', 'accept-terms')).toBe('added');

    expect(writes[0]?.where).toMatchObject({
      id: 'u1',
      pendingActions: 'verify-email',
      deletedAt: null,
    });

    expect(state.stored).toBe('accept-terms verify-email');

    expect(await store.addPendingAction?.('u1', 'accept-terms')).toBe('already');
    expect(await store.findPendingActions?.('u1')).toEqual(['accept-terms', 'verify-email']);

    expect(await store.findAccountState?.('u1')).toEqual({
      disabled: null,
      pendingActions: ['accept-terms', 'verify-email'],
    });

    expect(await store.removePendingAction?.('u1', 'verify-email')).toBe('removed');
    expect(await store.removePendingAction?.('u1', 'accept-terms')).toBe('removed');
    expect(state.stored).toBeNull();
    expect(await store.removePendingAction?.('u1', 'accept-terms')).toBe('already');
    expect(writes).toHaveLength(3);

    state.live = false;
    expect(await store.addPendingAction?.('u1', 'accept-terms')).toBe('missing');
    expect(await store.findPendingActions?.('u1')).toBeNull();
  });

  it('reads again and tries again when another write changed the column first, or a write conflict refused it', async () => {
    const state = { stored: null as string | null };
    const writes: { where: Record<string, unknown>; data: Record<string, unknown> }[] = [];
    let conflicts = 1;

    const racing = new PrismaUserStore({
      delegate: delegate({
        findFirst: async () => ({ id: 'u1', pendingActions: state.stored }),
        updateMany: async (args: unknown) => {
          const call = args as { where: Record<string, unknown>; data: Record<string, unknown> };

          writes.push(call);

          // The first try loses to another action written between the read and the write.
          if (writes.length === 1) {
            state.stored = 'verify-email';

            return { count: 0 };
          }

          if (conflicts-- > 0) throw prismaError('P2034');

          state.stored = call.data['pendingActions'] as string | null;

          return { count: 1 };
        },
      }),
      fields,
    });

    expect(await racing.addPendingAction?.('u1', 'accept-terms')).toBe('added');
    expect(writes).toHaveLength(3);
    expect(writes[1]?.where).toMatchObject({ pendingActions: 'verify-email' });
    expect(state.stored).toBe('accept-terms verify-email');
  });

  it('throws after ten lost tries, and rethrows any error but a write conflict at once', async () => {
    let tries = 0;

    const losing = new PrismaUserStore({
      delegate: delegate({
        findFirst: async () => ({ id: 'u1', pendingActions: null }),
        updateMany: async () => {
          tries++;

          return { count: 0 };
        },
      }),
      fields,
    });

    await expect(losing.addPendingAction?.('u1', 'accept-terms')).rejects.toThrow(
      'PrismaUserStore: the pending actions kept changing under the write',
    );

    expect(tries).toBe(10);

    const down = new PrismaUserStore({
      delegate: delegate({
        findFirst: async () => ({ id: 'u1', pendingActions: 'accept-terms' }),
        updateMany: async () => {
          throw outage;
        },
      }),
      fields,
    });

    await expect(down.removePendingAction?.('u1', 'accept-terms')).rejects.toBe(outage);
  });

  it('clears the column in a tombstone', async () => {
    const { store, writes } = actionRow('accept-terms');

    expect(await store.deleteUser('u1', { tombstone: { email: 'x', deletedAt: 1 } })).toBe(
      'deleted',
    );

    expect(writes.at(-1)?.data).toMatchObject({ pendingActions: null });
  });
});

describe('PrismaTwoFactorStore errors', () => {
  const unused = delegate({});

  const store = (
    overrides: Partial<
      Record<'factor' | 'recoveryCodes', Record<string, (...args: unknown[]) => Promise<unknown>>>
    >,
  ) =>
    new PrismaTwoFactorStore({
      factor: delegate(overrides.factor ?? {}),
      recoveryCodes: delegate(overrides.recoveryCodes ?? {}),
      trustedDevice: unused,
      stepUp: unused,
    });

  it('tries the guarded update again when a concurrent insert of a pending factor won', async () => {
    let updates = 0;

    const pending = store({
      factor: {
        updateMany: async () => ({ count: updates++ === 0 ? 0 : 1 }),
        create: async () => {
          throw prismaError('P2002');
        },
        findUnique: async () => ({ confirmed: false }),
      },
    });

    expect(await pending.putPendingFactor({ userId: 'u1', secret: 's', createdAt: 0 })).toBe(true);
    expect(updates).toBe(2);
  });

  it('rethrows any other error on a pending factor or a recovery code write', async () => {
    const failing = store({
      factor: {
        updateMany: async () => ({ count: 0 }),
        create: async () => {
          throw outage;
        },
      },
      recoveryCodes: {
        upsert: async () => {
          throw outage;
        },
      },
    });

    await expect(
      failing.putPendingFactor({ userId: 'u1', secret: 's', createdAt: 0 }),
    ).rejects.toBe(outage);

    await expect(failing.replaceRecoveryCodes('u1', ['a'])).rejects.toBe(outage);
  });

  it('writes the recovery codes again when a concurrent first write won the insert', async () => {
    let calls = 0;

    const codes = store({
      recoveryCodes: {
        upsert: async () => {
          if (calls++ === 0) throw prismaError('P2002');

          return {};
        },
      },
    });

    await codes.replaceRecoveryCodes('u1', ['a']);
    expect(calls).toBe(2);
  });
});

describe('PrismaMembershipStore errors', () => {
  const member = { scope: 's1', userId: 'u1', role: 'admin' };
  const input = { scope: 's1', userId: 'u1', from: 'admin', to: 'member', adminRoles: ['owner'] };

  function store(transaction: () => Promise<unknown>, version: number | null = 3) {
    return new PrismaMembershipStore({
      client: { $transaction: transaction },
      member: delegate({
        create: async () => {
          throw outage;
        },
        findUnique: async () => member,
        count: async () => 1,
        update: async () => ({}),
        delete: async () => ({}),
      }),
      scope: delegate({
        findUnique: async () => (version === null ? null : { version }),
        create: async () => ({}),
        update: async () => ({}),
      }),
    });
  }

  it('rethrows an outage from an add, and from a guarded write', async () => {
    const failing = store(async () => {
      throw outage;
    });

    await expect(failing.addMember(member)).rejects.toBe(outage);
    await expect(failing.changeRole(input)).rejects.toBe(outage);
  });

  it('decides again when a concurrent first write created the scope row', async () => {
    let calls = 0;

    const racing = store(async () => {
      if (calls++ === 0) throw prismaError('P2002');

      return [];
    }, null);

    expect(await racing.removeMember(input)).toBe('done');
    expect(calls).toBe(2);
  });

  it('gives up with an error after losing the race fifty times', async () => {
    let calls = 0;

    const losing = store(async () => {
      calls++;

      throw prismaError('P2025');
    });

    await expect(losing.changeRole(input)).rejects.toThrow('lost the race 50 times');
    expect(calls).toBe(50);
  });
});

describe('PrismaInvitationStore errors', () => {
  const invitation = {
    id: 'i1',
    hash: 'h'.repeat(64),
    scope: 's1',
    email: 'bob@example.com',
    inviterId: 'u1',
    payload: {},
    createdAt: Date.UTC(2026, 0, 1),
    expiresAt: Date.UTC(2026, 0, 8),
  };

  function store(transaction: () => Promise<unknown>, remove: () => Promise<unknown>) {
    return new PrismaInvitationStore({
      client: { $transaction: transaction },
      invitation: delegate({
        findUnique: async () => null,
        findMany: async () => [],
        create: async () => ({}),
        delete: remove,
        deleteMany: async () => ({ count: 0 }),
      }),
    });
  }

  it('rethrows an outage from a create and from a consume', async () => {
    const failing = store(
      async () => {
        throw outage;
      },
      async () => {
        throw outage;
      },
    );

    await expect(failing.create(invitation, invitation.createdAt)).rejects.toBe(outage);
    await expect(failing.consume(invitation.hash)).rejects.toBe(outage);
  });

  it('gives up after losing the create race to rows that keep vanishing', async () => {
    let calls = 0;

    const racing = store(
      async () => {
        calls++;
        throw prismaError('P2002');
      },
      async () => ({}),
    );

    await expect(racing.create(invitation, invitation.createdAt)).rejects.toThrow(
      'Invitation create lost the race 5 times; try again',
    );

    expect(calls).toBe(5);
  });
});

describe('PrismaProviderAccountStore errors', () => {
  const row = {
    provider: 'p',
    subject: 's',
    userId: 'u1',
    issuer: 'https://idp.example',
    createdAt: new Date(Date.UTC(2026, 0, 1)),
    accessToken: null,
    refreshToken: null,
    accessTokenExpiresAt: null,
  };

  const input = { userId: 'u1', provider: 'p', requireAnother: true };

  function store(
    transaction: () => Promise<unknown>,
    version: number | null = 3,
    rows: unknown[] = [row],
  ) {
    return new PrismaProviderAccountStore({
      client: { $transaction: transaction },
      account: delegate({
        create: async () => {
          throw outage;
        },
        findUnique: async () => row,
        findMany: async () => rows,
        count: async () => 1,
        delete: async () => ({}),
        deleteMany: async () => ({ count: rows.length }),
        updateMany: async () => ({ count: 1 }),
      }),
      owner: delegate({
        findUnique: async () => (version === null ? null : { version }),
        create: async () => ({}),
        update: async () => ({}),
      }),
    });
  }

  it('rethrows an outage from a link, and from an unlink', async () => {
    const failing = store(async () => {
      throw outage;
    });

    await expect(failing.link({ ...row, createdAt: 0, accessTokenExpiresAt: null })).rejects.toBe(
      outage,
    );

    await expect(failing.unlink(input)).rejects.toBe(outage);
    await expect(failing.unlinkAll('u1')).rejects.toBe(outage);
  });

  it('unlinkAll names the providers it removed, decides again after a race, and writes nothing for none', async () => {
    let calls = 0;

    const racing = store(async () => {
      if (calls++ === 0) throw prismaError('P2025');

      return [];
    });

    expect(await racing.unlinkAll('u1')).toEqual(['p']);
    expect(calls).toBe(2);

    const none = store(
      async () => {
        throw new Error('no write expected');
      },
      3,
      [],
    );

    expect(await none.unlinkAll('u1')).toEqual([]);
  });

  it('decides again when a concurrent first unlink created the owner row', async () => {
    let calls = 0;

    const racing = store(async () => {
      if (calls++ === 0) throw prismaError('P2002');

      return [];
    }, null);

    expect(await racing.unlink(input)).toBe('unlinked');
    expect(calls).toBe(2);
  });

  it('gives up with an error after losing the race fifty times', async () => {
    let calls = 0;

    const losing = store(async () => {
      calls++;

      throw prismaError('P2025');
    });

    await expect(losing.unlink(input)).rejects.toThrow('lost the race 50 times');
    expect(calls).toBe(50);
    await expect(losing.unlinkAll('u1')).rejects.toThrow('unlinkAll lost the race 50 times');
    expect(calls).toBe(100);
  });

  it('sends a replace again after a write conflict, pausing a little longer each time, throws after three, and rethrows anything else', async () => {
    const tokens = { accessToken: 'a', refreshToken: 'r', accessTokenExpiresAt: null };
    const replace = { userId: 'u1', provider: 'p', subject: 's', expected: tokens, tokens };
    let calls = 0;

    const replacing = (answer: (call: number) => unknown) =>
      new PrismaProviderAccountStore({
        client: { $transaction: async () => [] },
        account: delegate({ updateMany: async () => answer(++calls) }),
        owner: delegate({}),
      });

    const conflict = () => {
      throw prismaError('P2034');
    };

    vi.useFakeTimers();
    vi.spyOn(Math, 'random').mockReturnValue(0.5);

    const pauses = vi.spyOn(globalThis, 'setTimeout');

    try {
      // The pauses run on the fake clock: the replace settles once they have all passed.
      const lost = expect(replacing(conflict).replaceTokens(replace)).rejects.toMatchObject({
        code: 'P2034',
      });

      await vi.runAllTimersAsync();
      await lost;

      expect(calls).toBe(3);
      // 20 ms per try already made, plus half of 20 ms of jitter; none after the last try.
      expect(pauses.mock.calls.map(([, ms]) => ms)).toEqual([30, 50]);

      calls = 0;

      const won = replacing((call) => (call === 1 ? conflict() : { count: 1 })).replaceTokens(
        replace,
      );

      await vi.runAllTimersAsync();
      expect(await won).toBe(true);
      expect(calls).toBe(2);
    } finally {
      vi.useRealTimers();
      vi.restoreAllMocks();
    }

    await expect(
      replacing(() => {
        throw outage;
      }).replaceTokens(replace),
    ).rejects.toBe(outage);
  });
});

describe('PrismaApiKeyStore errors', () => {
  const key = {
    id: 'a'.repeat(24),
    userId: 'u1',
    name: 'CI',
    hash: 'h'.repeat(64),
    scopes: ['repo:read'],
    createdAt: Date.UTC(2026, 0, 1),
    expiresAt: null,
    lastUsedAt: null,
  };

  it('answers false for a taken id and rethrows anything else', async () => {
    const taken = new PrismaApiKeyStore(
      delegate({
        create: async () => {
          throw prismaError('P2002');
        },
      }),
    );

    expect(await taken.create(key)).toBe(false);

    const failing = new PrismaApiKeyStore(
      delegate({
        create: async () => {
          throw outage;
        },
      }),
    );

    await expect(failing.create(key)).rejects.toBe(outage);
  });
});
