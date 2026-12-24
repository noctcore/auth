// The answers an account deletion meets less often: malformed scope
// decisions, a store that answers `missing` or refuses a write midway, a
// request racing another tab or support, the job of an app that has since
// turned the grace period off, the cancel door's rate limit, and the
// membership plugin's decisions when the scope changes during the erasure.
import { describe, expect, it } from 'vitest';

import { AccountStepError, AuthConfigError, type AccountDeletionJob } from '../../src';
import { DISABLED_REASON } from '../../src/core/hooks';
import { expectedState } from '../../src/flows/accounts';
import { TOKEN_PURPOSE } from '../../src/crypto/purposes';
import { membership } from '../../src/plugins/membership';
import { MAX_VIEW_DEPTH } from '../../src/shared/frozen';
import { MemoryMembershipStore } from '../../src/testing';
import { membershipApp, SCOPE } from '../membership/setup';
import { cancelToken, graceApp, graceConfig } from './deletion-setup';
import { meta, setup } from './setup';

const ACTOR = 'support-7';
const HOUR = 3_600_000;
const DAY = 24 * HOUR;

/** The id of the erasure a failed call left, which a repeat names. */
function erasureId(failed: unknown): string {
  const id = (failed as AccountStepError).requestId;

  if (id === undefined) throw new Error('the call took no account over');

  return id;
}

/** Plain data nested one level deeper than a frozen view copies. */
function tooDeep(): Record<string, unknown> {
  const root: Record<string, unknown> = {};
  let level = root;

  for (let depth = 0; depth <= MAX_VIEW_DEPTH; depth++) {
    const next: Record<string, unknown> = {};

    level['next'] = next;
    level = next;
  }

  return root;
}

describe('scope decisions an app passes', () => {
  it('refuses scopes that are not an object of decisions, or too many of them', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    const many = Object.fromEntries(
      Array.from({ length: 1001 }, (_, i) => [`org_${i}`, { action: 'delete-scope' }]),
    );

    for (const scopes of ['org_1', ['org_1'], null, many, { org_1: 'delete-scope' }])
      await expect(
        t.auth.accounts.delete({ userId: session.userId, actor: ACTOR, scopes: scopes as never }),
      ).rejects.toThrow(AuthConfigError);

    expect((await t.auth.accounts.status(session.userId)).disabled).toBe(false);
  });

  it('the job of a grace period carries the decisions as plain data, and carries them out', async () => {
    const jobs: AccountDeletionJob[] = [];
    const t = membershipApp({}, graceConfig(jobs));
    const owner = await t.member('owner');
    const heir = await t.member('member');
    const scopes = { [SCOPE]: { action: 'transfer' as const, to: heir.userId } };

    expect(
      (await t.auth.accounts.requestDeletion({ session: owner.session, scopes, meta: meta() })).ok,
    ).toBe(true);

    expect(jobs).toEqual([
      {
        userId: owner.userId,
        deleteAt: expect.any(Number) as number,
        requestId: expect.any(String) as string,
        scopes,
      },
    ]);

    t.clock.advance(7 * 24 * 3_600_000);

    expect(await t.auth.jobs.processAccountDeletion(jobs[0] as AccountDeletionJob)).toEqual({
      result: 'deleted',
    });

    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'owner' });
  });

  // The clock stands still through every sequence below: the request id,
  // not the time, tells one request from another.

  it("a cancelled request's job never finishes a later request's erasure that a step left, in the same ms", async () => {
    const jobs: AccountDeletionJob[] = [];
    const t = membershipApp({}, graceConfig(jobs));
    const owner = await t.member('owner');
    const heir = await t.member('member');

    // Request A wipes the scope; the owner cancels it and, in the same
    // millisecond, asks again with B, which hands the scope to the heir.
    await t.auth.accounts.requestDeletion({
      session: owner.session,
      scopes: { [SCOPE]: { action: 'delete-scope' } },
      meta: meta(),
    });

    expect((await t.auth.accounts.cancelDeletion({ token: cancelToken(t), meta: meta() })).ok).toBe(
      true,
    );

    const again = await t.signedInUser(owner.email);

    await t.auth.accounts.requestDeletion({
      session: again.session,
      scopes: { [SCOPE]: { action: 'transfer', to: heir.userId } },
      meta: meta(),
    });

    const [jobA, jobB] = jobs as [AccountDeletionJob, AccountDeletionJob];

    expect(jobB.deleteAt).toBe(jobA.deleteAt);
    expect(jobB.requestId).not.toBe(jobA.requestId);

    // B's job runs at its date and stops midway, in the hooks.
    const changeRole = t.store.changeRole.bind(t.store);

    t.store.changeRole = async () => {
      throw new Error('store down');
    };

    t.clock.advance(7 * DAY);

    const failed: unknown = await t.auth.jobs
      .processAccountDeletion(jobB)
      .catch((error: unknown) => error);

    expect((failed as AccountStepError).failedSteps).toEqual(['hooks']);
    expect((failed as AccountStepError).requestId).toBe(jobB.requestId);
    expect((await t.stores.users.findDisabled(owner.userId))?.reason).toBe('deletion');

    // A's job runs in the same ms: the erasure under way is B's.
    t.store.changeRole = changeRole;

    expect(await t.auth.jobs.processAccountDeletion(jobA)).toEqual({ result: 'not_pending' });
    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'member' });
    expect(await t.stores.users.findById(owner.userId)).not.toBeNull();

    // B's retry finishes it with B's decisions.
    expect(await t.auth.jobs.processAccountDeletion(jobB)).toEqual({ result: 'deleted' });
    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'owner' });
  });

  it("support's erasure in the cancelled request's ms is never finished by that request's job", async () => {
    const jobs: AccountDeletionJob[] = [];
    const t = membershipApp({}, graceConfig(jobs));
    const owner = await t.member('owner');
    const heir = await t.member('member');
    const transfer = { [SCOPE]: { action: 'transfer' as const, to: heir.userId } };

    await t.auth.accounts.requestDeletion({
      session: owner.session,
      scopes: { [SCOPE]: { action: 'delete-scope' } },
      meta: meta(),
    });

    expect((await t.auth.accounts.cancelDeletion({ token: cancelToken(t), meta: meta() })).ok).toBe(
      true,
    );

    // Support erases in the same ms, handing the scope to the heir, and a step fails.
    const changeRole = t.store.changeRole.bind(t.store);

    t.store.changeRole = async () => {
      throw new Error('store down');
    };

    const failed: unknown = await t.auth.accounts
      .delete({ userId: owner.userId, actor: ACTOR, scopes: transfer })
      .catch((error: unknown) => error);

    const [jobA] = jobs as [AccountDeletionJob];

    expect((failed as AccountStepError).requestId).not.toBe(jobA.requestId);

    t.store.changeRole = changeRole;

    // A's job, due now or late, applies none of A's decisions.
    expect(await t.auth.jobs.processAccountDeletion(jobA)).toEqual({ result: 'not_pending' });
    t.clock.advance(7 * DAY);
    expect(await t.auth.jobs.processAccountDeletion(jobA)).toEqual({ result: 'not_pending' });
    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'member' });

    // Support repeats its own erasure, naming it, with the same decisions.
    expect(
      await t.auth.accounts.delete({
        userId: owner.userId,
        actor: ACTOR,
        scopes: transfer,
        requestId: erasureId(failed),
      }),
    ).toEqual({ result: 'deleted' });

    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'owner' });
  });

  it("a cancel and a new request between the job's read and its write leave the new request alone", async () => {
    const jobs: AccountDeletionJob[] = [];
    const t = membershipApp({}, graceConfig(jobs));
    const owner = await t.member('owner');
    const heir = await t.member('member');

    // Request A wipes the scope.
    await t.auth.accounts.requestDeletion({
      session: owner.session,
      scopes: { [SCOPE]: { action: 'delete-scope' } },
      meta: meta(),
    });

    const [jobA] = jobs as [AccountDeletionJob];
    const transition = t.stores.users.transitionDisabled.bind(t.stores.users);
    const raced: unknown[] = [];

    // A's job read the pending request; before its takeover writes, support
    // opens the account (the cancel link has expired by the job's date) and
    // the owner asks again in the same ms, handing the scope to the heir.
    t.stores.users.transitionDisabled = async (id, from, to) => {
      if (raced.length === 0 && to?.reason === 'deletion') {
        raced.push((await t.auth.accounts.enable({ userId: owner.userId, actor: ACTOR })).result);

        const again = await t.signedInUser(owner.email);

        raced.push(
          (
            await t.auth.accounts.requestDeletion({
              session: again.session,
              scopes: { [SCOPE]: { action: 'transfer', to: heir.userId } },
              meta: meta(),
            })
          ).ok,
        );
      }

      return transition(id, from, to);
    };

    t.clock.advance(7 * DAY);

    expect(await t.auth.jobs.processAccountDeletion(jobA)).toEqual({ result: 'not_pending' });
    expect(raced).toEqual(['enabled', true]);

    // B's request stands, untouched: pending, under its own id, with its own job.
    const jobB = jobs[1] as AccountDeletionJob;

    expect(await t.stores.users.findDisabled(owner.userId)).toMatchObject({
      reason: 'deletion_requested',
      ref: jobB.requestId,
    });

    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'member' });

    t.clock.advance(7 * DAY);
    expect(await t.auth.jobs.processAccountDeletion(jobB)).toEqual({ result: 'deleted' });
    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'owner' });
  });

  it("a new request between the job's read and the takeover's read is not taken over", async () => {
    const jobs: AccountDeletionJob[] = [];
    const t = membershipApp({}, graceConfig(jobs));
    const owner = await t.member('owner');
    const heir = await t.member('member');

    await t.auth.accounts.requestDeletion({
      session: owner.session,
      scopes: { [SCOPE]: { action: 'delete-scope' } },
      meta: meta(),
    });

    const [jobA] = jobs as [AccountDeletionJob];
    const findById = t.stores.users.findById.bind(t.stores.users);
    let armed = false;

    // The erasure's first read is the user row: support opens the account and
    // the owner asks again just before it, in the same ms.
    t.stores.users.findById = async (id) => {
      if (armed) {
        armed = false;
        await t.auth.accounts.enable({ userId: owner.userId, actor: ACTOR });

        const again = await t.signedInUser(owner.email);

        await t.auth.accounts.requestDeletion({
          session: again.session,
          scopes: { [SCOPE]: { action: 'transfer', to: heir.userId } },
          meta: meta(),
        });
      }

      return findById(id);
    };

    t.clock.advance(7 * DAY);
    armed = true;

    expect(await t.auth.jobs.processAccountDeletion(jobA)).toEqual({ result: 'not_pending' });
    expect(jobs).toHaveLength(2);

    expect(await t.stores.users.findDisabled(owner.userId)).toMatchObject({
      reason: 'deletion_requested',
      ref: (jobs[1] as AccountDeletionJob).requestId,
    });

    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'member' });
  });

  it("the job's own check stops a stale job before the due date and before the last admin plan", async () => {
    const jobs: AccountDeletionJob[] = [];
    const t = membershipApp({}, graceConfig(jobs));
    const owner = await t.member('owner');
    const admin = await t.member('admin');
    const heir = await t.member('member');

    // Request A needs no decision: another admin is there.
    await t.auth.accounts.requestDeletion({ session: owner.session, meta: meta() });
    await t.auth.accounts.enable({ userId: owner.userId, actor: ACTOR });

    // The other admin leaves; request B, in the same ms, hands the scope on.
    await t.store.removeMember({
      scope: SCOPE,
      userId: admin.userId,
      from: 'admin',
      adminRoles: [],
    });

    const again = await t.signedInUser(owner.email);

    await t.auth.accounts.requestDeletion({
      session: again.session,
      scopes: { [SCOPE]: { action: 'transfer', to: heir.userId } },
      meta: meta(),
    });

    const [jobA] = jobs as [AccountDeletionJob];

    // Early, A's job is not merely not due: it is not B's.
    expect(await t.auth.jobs.processAccountDeletion(jobA)).toEqual({ result: 'not_pending' });

    // At its date it plans nothing with A's (empty) decisions: no refusal row.
    t.clock.advance(7 * DAY);
    expect(await t.auth.jobs.processAccountDeletion(jobA)).toEqual({ result: 'not_pending' });
    expect(t.audit.types()).not.toContain('account.deletion_refused');
  });

  it("an old request's cancel never clears a newer request", async () => {
    const jobs: AccountDeletionJob[] = [];
    const t = membershipApp({}, graceConfig(jobs));
    const owner = await t.member('owner');
    const heir = await t.member('member');

    await t.auth.accounts.requestDeletion({
      session: owner.session,
      scopes: { [SCOPE]: { action: 'delete-scope' } },
      meta: meta(),
    });

    const token = cancelToken(t);
    const transition = t.stores.users.transitionDisabled.bind(t.stores.users);
    let armed = true;

    // The cancel read request A; before its clear writes, support opens the
    // account and the owner asks again with B, in the same ms.
    t.stores.users.transitionDisabled = async (id, from, to) => {
      if (armed && to === null) {
        armed = false;
        await t.auth.accounts.enable({ userId: owner.userId, actor: ACTOR });

        const again = await t.signedInUser(owner.email);

        await t.auth.accounts.requestDeletion({
          session: again.session,
          scopes: { [SCOPE]: { action: 'transfer', to: heir.userId } },
          meta: meta(),
        });
      }

      return transition(id, from, to);
    };

    expect(await t.auth.accounts.cancelDeletion({ token, meta: meta() })).toMatchObject({
      ok: false,
      reason: 'deletion_not_pending',
    });

    expect(await t.stores.users.findDisabled(owner.userId)).toMatchObject({
      reason: 'deletion_requested',
      ref: (jobs[1] as AccountDeletionJob).requestId,
    });
  });

  it('support erasing a pending request gets an id of its own, which the request job never matches', async () => {
    const jobs: AccountDeletionJob[] = [];
    const t = membershipApp({}, graceConfig(jobs));
    const owner = await t.member('owner');
    const heir = await t.member('member');

    await t.auth.accounts.requestDeletion({
      session: owner.session,
      scopes: { [SCOPE]: { action: 'delete-scope' } },
      meta: meta(),
    });

    // Support erases in the same millisecond, handing the scope to the heir, and a step fails.
    const changeRole = t.store.changeRole.bind(t.store);

    t.store.changeRole = async () => {
      throw new Error('store down');
    };

    const failed: unknown = await t.auth.accounts
      .delete({
        userId: owner.userId,
        actor: ACTOR,
        scopes: { [SCOPE]: { action: 'transfer', to: heir.userId } },
      })
      .catch((error: unknown) => error);

    const [job] = jobs as [AccountDeletionJob];

    expect((failed as AccountStepError).requestId).not.toBe(job.requestId);

    t.store.changeRole = changeRole;
    t.clock.advance(7 * DAY);

    expect(await t.auth.jobs.processAccountDeletion(job)).toEqual({ result: 'not_pending' });
    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'member' });

    expect(
      await t.auth.accounts.delete({
        userId: owner.userId,
        actor: ACTOR,
        scopes: { [SCOPE]: { action: 'transfer', to: heir.userId } },
        requestId: erasureId(failed),
      }),
    ).toEqual({ result: 'deleted' });

    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'owner' });
  });

  it('a request with a grace period refuses the last admin before anything is written', async () => {
    const jobs: AccountDeletionJob[] = [];
    const t = membershipApp({}, graceConfig(jobs));
    const owner = await t.member('owner');

    expect(
      await t.auth.accounts.requestDeletion({ session: owner.session, meta: meta() }),
    ).toMatchObject({ ok: false, code: 'last_admin', reason: 'sole_admin_of_scope' });

    expect(jobs).toEqual([]);
    expect((await t.auth.accounts.status(owner.userId)).disabled).toBe(false);
    expect(await t.sessionOf(owner.token)).not.toBeNull();
  });
});

describe('a store that answers missing midway', () => {
  it('a user gone between the read and the state write answers missing, writing nothing else', async () => {
    const t = setup();
    const { token, session } = await t.signedInUser();

    t.stores.users.transitionDisabled = async () => 'missing';

    expect(await t.auth.accounts.delete({ userId: session.userId, actor: ACTOR })).toEqual({
      result: 'missing',
    });

    expect(await t.sessionOf(token)).not.toBeNull();
    expect(t.audit.types()).not.toContain('account.deletion_started');
  });

  it('a row another erasure deleted first answers missing, with no second end row', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    t.stores.users.deleteUser = async () => 'missing';

    expect(await t.auth.accounts.delete({ userId: session.userId, actor: ACTOR })).toEqual({
      result: 'missing',
    });

    expect(t.audit.types()).toContain('account.deletion_started');
    expect(t.audit.types()).not.toContain('account.deleted');
  });
});

describe('requestDeletion with a user or session it cannot hand to the hooks', () => {
  it('refuses a user nested too deep, with its audit row, and writes nothing', async () => {
    const t = setup();
    const { token, session } = await t.signedInUser();
    const findById = t.stores.users.findById.bind(t.stores.users);

    t.stores.users.findById = async (id) => {
      const user = await findById(id);

      return user && { ...user, profile: tooDeep() };
    };

    expect(await t.auth.accounts.requestDeletion({ session, meta: meta() })).toMatchObject({
      ok: false,
      code: 'forbidden',
    });

    expect(t.audit.events.find((e) => e.type === 'account.deletion_refused')).toMatchObject({
      userId: session.userId,
    });

    expect(await t.sessionOf(token)).not.toBeNull();
  });

  it('refuses a session nested too deep, with its audit row, and writes nothing', async () => {
    const t = setup();
    const { token, session } = await t.signedInUser();
    const get = t.stores.sessions.get.bind(t.stores.sessions);

    t.stores.sessions.get = async (id) => {
      const stored = await get(id);

      return stored && { ...stored, extra: tooDeep() };
    };

    expect(await t.auth.accounts.requestDeletion({ session, meta: meta() })).toMatchObject({
      ok: false,
      code: 'forbidden',
      reason: expect.stringMatching(/^session_/u) as string,
    });

    t.stores.sessions.get = get;
    expect(await t.sessionOf(token)).not.toBeNull();
    expect((await t.auth.accounts.status(session.userId)).disabled).toBe(false);
  });
});

describe('requestDeletion with a grace period racing another write', () => {
  it('a state write that fails throws step state, and the link it issued opens nothing', async () => {
    const t = graceApp();
    const { token, session } = await t.signedInUser();

    t.stores.users.disableAccount = async () => {
      throw new Error('users down');
    };

    const failed = await t.auth.accounts
      .requestDeletion({ session, meta: meta() })
      .catch((error: unknown) => error);

    expect(failed).toBeInstanceOf(AccountStepError);
    expect((failed as AccountStepError).step).toBe('state');
    expect(await t.sessionOf(token)).not.toBeNull();
    expect(t.mailer.last('account-deletion-requested')).toBeUndefined();
  });

  it('a request of another tab that closed it first: this mail goes out', async () => {
    const t = graceApp();
    const { session } = await t.signedInUser();
    const disableAccount = t.stores.users.disableAccount.bind(t.stores.users);

    // The other tab's request lands between this one's link and its state write.
    t.stores.users.disableAccount = async (userId, state) => {
      await disableAccount(userId, state);

      return 'already';
    };

    const requested = await t.auth.accounts.requestDeletion({ session, meta: meta() });

    expect(requested).toMatchObject({
      ok: true,
      value: { deleteAt: expect.any(Number) as number },
    });

    expect(cancelToken(t)).not.toBe('');

    expect(
      await t.auth.accounts.inspectDeletionCancel({ token: cancelToken(t), meta: meta() }),
    ).toMatchObject({ ok: true });
  });

  it('support closed it first: the link is voided and the request answers session_expired', async () => {
    const t = graceApp();
    const { session } = await t.signedInUser();
    const disableAccount = t.stores.users.disableAccount.bind(t.stores.users);

    t.stores.users.disableAccount = async (userId) => {
      await disableAccount(userId, { disabledAt: t.clock.now(), reason: 'fraud', actor: ACTOR });

      return 'already';
    };

    expect(await t.auth.accounts.requestDeletion({ session, meta: meta() })).toMatchObject({
      ok: false,
      code: 'session_expired',
      reason: DISABLED_REASON,
    });

    expect(
      await t.stores.tokens.findByUser(TOKEN_PURPOSE.accountDeletionCancel, session.userId),
    ).toBeNull();

    expect(t.mailer.last('account-deletion-requested')).toBeUndefined();
    expect((await t.stores.users.findDisabled(session.userId))?.reason).toBe('fraud');
  });

  it('a user deleted meanwhile: the link is voided and the request answers a deletion', async () => {
    const t = graceApp();
    const { session } = await t.signedInUser();

    t.stores.users.disableAccount = async () => 'missing';

    expect(await t.auth.accounts.requestDeletion({ session, meta: meta() })).toEqual({
      ok: true,
      value: { deleteAt: null },
    });

    expect(
      await t.stores.tokens.findByUser(TOKEN_PURPOSE.accountDeletionCancel, session.userId),
    ).toBeNull();

    expect(t.mailer.last('account-deletion-requested')).toBeUndefined();
  });
});

describe('the cancel link and the job at their edges', () => {
  it('the job keeps to the mailed deleteAt, whatever the grace period is today', async () => {
    const jobs: AccountDeletionJob[] = [];
    const t = setup(graceConfig(jobs));
    const { session } = await t.signedInUser();

    expect((await t.auth.accounts.requestDeletion({ session, meta: meta() })).ok).toBe(true);

    const job = jobs[0] as AccountDeletionJob;

    // The date the mail named, not today's grace period: a job carrying a
    // later date (an app that lengthened the period and rescheduled) waits
    // for it, and the job as scheduled runs at the mailed date.
    t.clock.advance(7 * DAY);

    expect(
      await t.auth.jobs.processAccountDeletion({ ...job, deleteAt: job.deleteAt + DAY }),
    ).toEqual({ result: 'not_due', deleteAt: job.deleteAt + DAY });

    expect(await t.auth.jobs.processAccountDeletion(job)).toEqual({ result: 'deleted' });
  });

  it('the job of an app that turned the grace period off waits an hour after the request', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    await t.stores.users.disableAccount(session.userId, {
      disabledAt: t.clock.now(),
      reason: 'deletion_requested',
      actor: 'self',
      ref: 'request-1',
    });

    const job = { userId: session.userId, deleteAt: t.clock.now(), requestId: 'request-1' };

    expect(await t.auth.jobs.processAccountDeletion(job)).toEqual({
      result: 'not_due',
      deleteAt: t.clock.now() + HOUR,
    });

    t.clock.advance(HOUR);
    expect(await t.auth.jobs.processAccountDeletion(job)).toEqual({ result: 'deleted' });
  });

  it('a stale job of a cancelled request does not erase the account its owner asked to delete again in the same ms', async () => {
    const t = graceApp();
    const { session } = await t.signedInUser();
    const scopes = { org_1: { action: 'delete-scope' as const } };

    // Request 1, cancelled, and request 2, all in one millisecond.
    await t.auth.accounts.requestDeletion({ session, scopes, meta: meta() });

    expect((await t.auth.accounts.cancelDeletion({ token: cancelToken(t), meta: meta() })).ok).toBe(
      true,
    );

    const again = await t.signedInUser();

    expect(
      (await t.auth.accounts.requestDeletion({ session: again.session, meta: meta() })).ok,
    ).toBe(true);

    const [first, second] = t.jobs as [AccountDeletionJob, AccountDeletionJob];

    expect(second.deleteAt).toBe(first.deleteAt);

    // Job 1, even early, is not the request on the account.
    expect(await t.auth.jobs.processAccountDeletion(first)).toEqual({ result: 'not_pending' });

    // The second mail's link keeps the account.
    expect(
      await t.auth.accounts.inspectDeletionCancel({ token: cancelToken(t), meta: meta() }),
    ).toEqual({ ok: true, value: { deleteAt: second.deleteAt } });

    // Job 1 runs at its date: the account is pending deletion again, but not by its request.
    t.clock.advance(7 * DAY);
    expect(await t.auth.jobs.processAccountDeletion(first)).toEqual({ result: 'not_pending' });
    expect(await t.stores.users.findById(session.userId)).not.toBeNull();

    // Job 2 erases, with its own (empty) decisions.
    expect(await t.auth.jobs.processAccountDeletion(second)).toEqual({ result: 'deleted' });
  });

  it('a job without a requestId is a config error, not a silent not_pending', async () => {
    const t = graceApp();
    const { session } = await t.signedInUser();

    await t.auth.accounts.requestDeletion({ session, meta: meta() });
    t.clock.advance(7 * DAY);

    const job = t.jobs[0] as AccountDeletionJob;

    for (const requestId of [undefined, null, '', 1])
      await expect(
        t.auth.jobs.processAccountDeletion({
          ...job,
          requestId,
        } as unknown as AccountDeletionJob),
      ).rejects.toThrow(AuthConfigError);

    expect(await t.auth.jobs.processAccountDeletion(job)).toEqual({ result: 'deleted' });
  });

  it('the job refuses a deleteAt that is not a number of ms', async () => {
    const t = setup();

    for (const deleteAt of [Number.NaN, Infinity, '1' as unknown as number])
      await expect(
        t.auth.jobs.processAccountDeletion({ userId: 'u1', deleteAt, requestId: 'none' }),
      ).rejects.toThrow(AuthConfigError);
  });

  it('opening and spending the link are rate limited per IP', async () => {
    const t = graceApp();

    const answers = [];

    for (let i = 0; i < 11; i++)
      answers.push(await t.auth.accounts.inspectDeletionCancel({ token: 'x', meta: meta() }));

    expect(answers.at(-1)).toMatchObject({ ok: false, code: 'rate_limited' });

    expect(await t.auth.accounts.cancelDeletion({ token: 'x', meta: meta() })).toMatchObject({
      ok: false,
      code: 'rate_limited',
    });
  });

  it('the page of a link whose account an erasure took over shows nothing to cancel', async () => {
    const t = graceApp();
    const { session } = await t.signedInUser();

    await t.auth.accounts.requestDeletion({ session, meta: meta() });

    await t.stores.users.transitionDisabled(
      session.userId,
      expectedState(await t.stores.users.findDisabled(session.userId)),
      {
        disabledAt: t.clock.now(),
        reason: 'deletion',
        actor: ACTOR,
      },
    );

    expect(
      await t.auth.accounts.inspectDeletionCancel({ token: cancelToken(t), meta: meta() }),
    ).toMatchObject({ ok: false, code: 'invalid_token', reason: 'deletion_not_pending' });
  });

  it('a job whose request support replaced after the job read it erases nothing', async () => {
    const t = graceApp();
    const { session } = await t.signedInUser();

    await t.auth.accounts.requestDeletion({ session, meta: meta() });
    t.clock.advance(7 * DAY);

    // Support's closure lands between the job's read and the erasure's takeover.
    const findById = t.stores.users.findById.bind(t.stores.users);

    t.stores.users.findById = async (id) => {
      await t.stores.users.transitionDisabled(
        id,
        expectedState(await t.stores.users.findDisabled(id)),
        {
          disabledAt: t.clock.now(),
          reason: 'fraud',
          actor: ACTOR,
        },
      );

      return findById(id);
    };

    expect(await t.auth.jobs.processAccountDeletion(t.jobs[0] as AccountDeletionJob)).toEqual({
      result: 'not_pending',
    });

    expect((await t.stores.users.findDisabled(session.userId))?.reason).toBe('fraud');
    expect(t.audit.types()).not.toContain('account.deletion_started');
  });

  it('a takeover whose state keeps moving stops with step state after three reads', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    t.stores.users.transitionDisabled = async () => 'stale';

    await expect(
      t.auth.accounts.delete({ userId: session.userId, actor: ACTOR }),
    ).rejects.toMatchObject({ step: 'state' });

    expect(t.audit.types()).not.toContain('account.deletion_started');
  });

  it('a cancel that lost the race to the job after the redeem opens nothing', async () => {
    const t = graceApp();
    const { session } = await t.signedInUser();

    await t.auth.accounts.requestDeletion({ session, meta: meta() });

    // The erasure takes the state over between the redeem and the clear.
    const transition = t.stores.users.transitionDisabled.bind(t.stores.users);

    t.stores.users.transitionDisabled = async (userId, from, to) => {
      await transition(userId, expectedState(await t.stores.users.findDisabled(userId)), {
        disabledAt: t.clock.now(),
        reason: 'deletion',
        actor: 'self',
      });

      return transition(userId, from, to);
    };

    expect(
      await t.auth.accounts.cancelDeletion({ token: cancelToken(t), meta: meta() }),
    ).toMatchObject({ ok: false, code: 'invalid_token', reason: 'deletion_not_pending' });

    expect(t.audit.types()).not.toContain('account.deletion_cancelled');
    expect((await t.stores.users.findDisabled(session.userId))?.reason).toBe('deletion');
  });
});

describe('the membership plugin when the scope changes during the erasure', () => {
  it('a transfer decision for a scope with another admin is ignored and changes no role', async () => {
    const t = membershipApp();
    const owner = await t.member('owner');
    const admin = await t.member('admin');

    expect(
      await t.auth.accounts.delete({
        userId: owner.userId,
        actor: ACTOR,
        scopes: { [SCOPE]: { action: 'transfer', to: admin.userId } },
      }),
    ).toEqual({ result: 'deleted' });

    expect(await t.store.findMember(SCOPE, admin.userId)).toMatchObject({ role: 'admin' });
    expect(t.audit.types()).not.toContain('membership.role_changed');
  });

  it('an heir who left after the plan stops the erasure before the user row', async () => {
    const t = membershipApp();
    const owner = await t.member('owner');
    const heir = await t.member('member');
    const listByUser = t.store.listByUser.bind(t.store);
    let reads = 0;

    // The plan reads the memberships first; the heir leaves before the removal reads them.
    t.store.listByUser = async (userId) => {
      if (++reads === 2)
        await t.store.removeMember({
          scope: SCOPE,
          userId: heir.userId,
          from: 'member',
          adminRoles: [],
        });

      return listByUser(userId);
    };

    const failed = await t.auth.accounts
      .delete({
        userId: owner.userId,
        actor: ACTOR,
        scopes: { [SCOPE]: { action: 'transfer', to: heir.userId } },
      })
      .catch((error: unknown) => error);

    expect((failed as AccountStepError).failedSteps).toEqual(['hooks']);
    expect(await t.stores.users.findById(owner.userId)).not.toBeNull();
    expect(await t.store.findMember(SCOPE, owner.userId)).toMatchObject({ role: 'owner' });
  });

  it('a role change the store refuses during a transfer stops the erasure', async () => {
    const t = membershipApp();
    const owner = await t.member('owner');
    const heir = await t.member('member');

    t.store.changeRole = async () => 'stale';

    const failed = await t.auth.accounts
      .delete({
        userId: owner.userId,
        actor: ACTOR,
        scopes: { [SCOPE]: { action: 'transfer', to: heir.userId } },
      })
      .catch((error: unknown) => error);

    expect((failed as AccountStepError).failedSteps).toEqual(['hooks']);

    expect(((failed as AccountStepError).cause as Error).message).toMatch(
      /transfer.*refused \(stale\)/u,
    );

    expect(await t.store.findMember(SCOPE, owner.userId)).toMatchObject({ role: 'owner' });
  });

  it('a membership removed meanwhile is skipped, and a role changed meanwhile is read again', async () => {
    const t = membershipApp();

    await t.member('owner');
    await t.member('owner', 'org_2');
    const member = await t.member('member');

    await t.store.addMember({ scope: 'org_2', userId: member.userId, role: 'viewer' });

    const removeMember = t.store.removeMember.bind(t.store);
    const answers: string[] = ['missing', 'stale'];

    t.store.removeMember = async (input) => {
      const scripted = answers.shift();

      if (scripted === 'missing') {
        await removeMember(input);

        return 'missing';
      }

      if (scripted === 'stale') return 'stale';

      return removeMember(input);
    };

    expect(await t.auth.accounts.delete({ userId: member.userId, actor: ACTOR })).toEqual({
      result: 'deleted',
    });

    expect(await t.store.listByUser(member.userId)).toEqual([]);

    // Only the removal this erasure made writes its row.
    expect(
      t.audit.events.filter((e) => e.type === 'membership.removed').map((e) => e.data?.['scope']),
    ).toEqual(['org_2']);
  });

  it('a role that keeps changing stops the erasure after three reads', async () => {
    const t = membershipApp();

    await t.member('owner');
    const member = await t.member('member');
    let tries = 0;

    t.store.removeMember = async () => {
      tries++;

      return 'stale';
    };

    const failed = await t.auth.accounts
      .delete({ userId: member.userId, actor: ACTOR })
      .catch((error: unknown) => error);

    expect((failed as AccountStepError).failedSteps).toEqual(['hooks']);
    expect(tries).toBe(3);
  });

  it('delete-scope skips a member who left meanwhile and stops on a role that changed', async () => {
    const t = membershipApp();
    const owner = await t.member('owner');
    const left = await t.member('member');
    const removeMember = t.store.removeMember.bind(t.store);

    t.store.removeMember = async (input) => {
      if (input.userId === left.userId) {
        await removeMember(input);

        return 'missing';
      }

      return removeMember(input);
    };

    expect(
      await t.auth.accounts.delete({
        userId: owner.userId,
        actor: ACTOR,
        scopes: { [SCOPE]: { action: 'delete-scope' } },
      }),
    ).toEqual({ result: 'deleted' });

    expect(
      t.audit.events.filter((e) => e.type === 'membership.removed').map((e) => e.data?.['target']),
    ).toEqual([owner.userId]);

    const u = membershipApp();
    const second = await u.member('owner');

    await u.member('member');
    u.store.removeMember = async () => 'stale';

    const failed = await u.auth.accounts
      .delete({
        userId: second.userId,
        actor: ACTOR,
        scopes: { [SCOPE]: { action: 'delete-scope' } },
      })
      .catch((error: unknown) => error);

    expect((failed as AccountStepError).failedSteps).toEqual(['hooks']);
    expect(await u.stores.users.findById(second.userId)).not.toBeNull();
  });

  it('a plugin whose hooks run before createAuth bound it refuses as a config error', async () => {
    const plugin = membership({ store: new MemoryMembershipStore(), adminRoles: ['owner'] });

    // The membership plugin registers one hook here, not a list.
    const hook = plugin.hooks?.beforeAccountDeletion as (context: {
      userId: string;
      scopes: ReadonlyMap<string, never>;
    }) => unknown;

    const plan = async () => {
      await hook({ userId: 'u', scopes: new Map<string, never>() });
    };

    await expect(plan()).rejects.toThrow(AuthConfigError);
  });
});

describe('the membership plugin when a membership goes during its removal', () => {
  it('a removal that met a changed role and then finds the membership gone is done', async () => {
    const t = membershipApp();

    await t.member('owner');
    const member = await t.member('member');
    const removeMember = t.store.removeMember.bind(t.store);

    // Removed by someone else right as this erasure met a stale role.
    t.store.removeMember = async (input) => {
      await removeMember(input);

      return 'stale';
    };

    expect(await t.auth.accounts.delete({ userId: member.userId, actor: ACTOR })).toEqual({
      result: 'deleted',
    });

    expect(await t.store.findMember(SCOPE, member.userId)).toBeNull();
  });
});

describe('support meeting an erasure already under way', () => {
  /** An owner whose request's erasure stopped at a failed step, and the heir the request named. */
  async function stoppedErasure(failing: 'changeRole' | 'deleteUser') {
    const jobs: AccountDeletionJob[] = [];
    const t = membershipApp({}, graceConfig(jobs));
    const owner = await t.member('owner');
    const heir = await t.member('member');

    await t.auth.accounts.requestDeletion({
      session: owner.session,
      scopes: { [SCOPE]: { action: 'transfer', to: heir.userId } },
      meta: meta(),
    });

    const job = jobs[0] as AccountDeletionJob;
    const changeRole = t.store.changeRole.bind(t.store);
    const deleteUser = t.stores.users.deleteUser?.bind(t.stores.users);

    if (failing === 'changeRole')
      t.store.changeRole = async () => {
        throw new Error('store down');
      };
    else
      t.stores.users.deleteUser = async () => {
        throw new Error('store down');
      };

    t.clock.advance(7 * DAY);

    const failed: unknown = await t.auth.jobs
      .processAccountDeletion(job)
      .catch((error: unknown) => error);

    t.store.changeRole = changeRole;
    t.stores.users.deleteUser = deleteUser;

    return { t, job, owner, heir, failed: failed as AccountStepError };
  }

  it('refuses scope decisions for an erasure another run began, and writes nothing', async () => {
    const { t, job, owner, heir, failed } = await stoppedErasure('changeRole');

    expect(failed.failedSteps).toEqual(['hooks']);

    const rows = t.audit.events.length;

    // The decisions would wipe the scope the request handed to the heir.
    expect(
      await t.auth.accounts.delete({
        userId: owner.userId,
        actor: ACTOR,
        scopes: { [SCOPE]: { action: 'delete-scope' } },
      }),
    ).toEqual({ result: 'erasure_in_progress' });

    // Decisions that leave the scope uncovered are refused the same way,
    // before the plan, so no refusal row either.
    expect(
      await t.auth.accounts.delete({
        userId: owner.userId,
        actor: ACTOR,
        scopes: { org_other: { action: 'delete-scope' } },
      }),
    ).toEqual({ result: 'erasure_in_progress' });

    // Another erasure's id is refused too.
    expect(
      await t.auth.accounts.delete({
        userId: owner.userId,
        actor: ACTOR,
        scopes: { [SCOPE]: { action: 'delete-scope' } },
        requestId: 'another-erasure',
      }),
    ).toEqual({ result: 'erasure_in_progress' });

    expect(t.audit.events.length).toBe(rows);
    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'member' });

    expect(await t.stores.users.findDisabled(owner.userId)).toMatchObject({
      reason: 'deletion',
      ref: job.requestId,
    });

    // The request's own job finishes it with its decisions.
    expect(await t.auth.jobs.processAccountDeletion(job)).toEqual({ result: 'deleted' });
    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'owner' });
  });

  it('refuses decisions when an erasure starts between its check and its takeover', async () => {
    const jobs: AccountDeletionJob[] = [];
    const t = membershipApp({}, graceConfig(jobs));
    const owner = await t.member('owner');
    const heir = await t.member('member');

    await t.auth.accounts.requestDeletion({
      session: owner.session,
      scopes: { [SCOPE]: { action: 'transfer', to: heir.userId } },
      meta: meta(),
    });

    const job = jobs[0] as AccountDeletionJob;
    const users = t.stores.users;
    const findDisabled = users.findDisabled?.bind(users);
    const transition = users.transitionDisabled?.bind(users);
    let reads = 0;

    // The second read is the takeover's: the request's erasure took the
    // account over just before it.
    users.findDisabled = async (id) => {
      reads++;

      if (reads === 2) {
        const pending = await findDisabled?.(id);

        await transition?.(id, expectedState(pending ?? null), {
          disabledAt: t.clock.now(),
          reason: 'deletion',
          actor: 'self',
          ref: job.requestId,
        });
      }

      return (await findDisabled?.(id)) ?? null;
    };

    expect(
      await t.auth.accounts.delete({
        userId: owner.userId,
        actor: ACTOR,
        scopes: { [SCOPE]: { action: 'delete-scope' } },
      }),
    ).toEqual({ result: 'erasure_in_progress' });

    users.findDisabled = findDisabled;

    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'member' });
    expect(t.audit.types()).not.toContain('account.deletion_started');
  });

  it('finishes an erasure under way without decisions, with the decisions already in force', async () => {
    // The request's job handed the scope over, then the user row failed.
    const { t, owner, heir, failed } = await stoppedErasure('deleteUser');

    expect(failed.failedSteps).toEqual(['user']);
    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'owner' });

    expect(await t.auth.accounts.delete({ userId: owner.userId, actor: ACTOR })).toEqual({
      result: 'deleted',
    });

    expect(await t.stores.users.findById(owner.userId)).toBeNull();
    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'owner' });
  });

  it('without decisions, answers last_admin while a scope still needs the decision only the job carries', async () => {
    const { t, job, owner, heir } = await stoppedErasure('changeRole');

    expect(await t.auth.accounts.delete({ userId: owner.userId, actor: ACTOR })).toEqual({
      result: 'last_admin',
      scopes: [SCOPE],
    });

    expect(await t.auth.jobs.processAccountDeletion(job)).toEqual({ result: 'deleted' });
    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'owner' });
  });

  it("repeats support's own erasure with its decisions when the call names it", async () => {
    const t = membershipApp();
    const owner = await t.member('owner');
    const heir = await t.member('member');
    const scopes = { [SCOPE]: { action: 'transfer' as const, to: heir.userId } };
    const changeRole = t.store.changeRole.bind(t.store);

    t.store.changeRole = async () => {
      throw new Error('store down');
    };

    const failed: unknown = await t.auth.accounts
      .delete({ userId: owner.userId, actor: ACTOR, scopes })
      .catch((error: unknown) => error);

    t.store.changeRole = changeRole;

    const requestId = erasureId(failed);

    expect(requestId).toMatch(/^[\w-]{22}$/u);

    expect(await t.auth.accounts.delete({ userId: owner.userId, actor: ACTOR, scopes })).toEqual({
      result: 'erasure_in_progress',
    });

    expect(
      await t.auth.accounts.delete({ userId: owner.userId, actor: ACTOR, scopes, requestId }),
    ).toEqual({ result: 'deleted' });

    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'owner' });
  });

  it("never lets support join the owner's erasure with the id of the owner's failed job", async () => {
    // The owner hands the scope to the heir; the job fails at changeRole.
    const { t, job, owner, heir, failed } = await stoppedErasure('changeRole');

    expect(failed.requestId).toBe(job.requestId);

    expect(
      await t.auth.accounts.delete({
        userId: owner.userId,
        actor: ACTOR,
        scopes: { [SCOPE]: { action: 'delete-scope' } },
        requestId: erasureId(failed),
      }),
    ).toEqual({ result: 'erasure_in_progress' });

    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'member' });
    expect(await t.auth.jobs.processAccountDeletion(job)).toEqual({ result: 'deleted' });
    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'owner' });
  });

  it("joins support's own erasure only for the support actor that began it", async () => {
    const t = membershipApp();
    const owner = await t.member('owner');
    const heir = await t.member('member');
    const changeRole = t.store.changeRole.bind(t.store);

    t.store.changeRole = async () => {
      throw new Error('store down');
    };

    const failed: unknown = await t.auth.accounts
      .delete({
        userId: owner.userId,
        actor: ACTOR,
        scopes: { [SCOPE]: { action: 'transfer', to: heir.userId } },
      })
      .catch((error: unknown) => error);

    t.store.changeRole = changeRole;

    // Another support user holds the id but did not begin this erasure.
    expect(
      await t.auth.accounts.delete({
        userId: owner.userId,
        actor: 'support-8',
        scopes: { [SCOPE]: { action: 'delete-scope' } },
        requestId: erasureId(failed),
      }),
    ).toEqual({ result: 'erasure_in_progress' });

    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'member' });

    expect(
      await t.auth.accounts.delete({
        userId: owner.userId,
        actor: ACTOR,
        scopes: { [SCOPE]: { action: 'transfer', to: heir.userId } },
        requestId: erasureId(failed),
      }),
    ).toEqual({ result: 'deleted' });

    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'owner' });
  });

  it("refuses the owner's immediate erasure when support's erasure landed after its session check", async () => {
    const t = membershipApp();
    const owner = await t.member('owner');
    const heir = await t.member('member');
    const transfer = { [SCOPE]: { action: 'transfer' as const, to: heir.userId } };
    const users = t.stores.users;
    const findById = users.findById.bind(users);
    const changeRole = t.store.changeRole.bind(t.store);
    let raced = false;
    let supportFailure: unknown;

    // Right after the owner's session check, support erases with a transfer
    // and a step fails after its takeover.
    users.findById = async (id) => {
      if (!raced) {
        raced = true;

        t.store.changeRole = async () => {
          throw new Error('store down');
        };

        supportFailure = await t.auth.accounts
          .delete({ userId: owner.userId, actor: ACTOR, scopes: transfer })
          .catch((error: unknown) => error);

        t.store.changeRole = changeRole;
      }

      return findById(id);
    };

    expect(
      await t.auth.accounts.requestDeletion({
        session: owner.session,
        scopes: { [SCOPE]: { action: 'delete-scope' } },
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, code: 'session_expired', reason: 'disabled_account' });

    users.findById = findById;

    expect(
      t.audit.events.filter(
        (e) => e.type === 'account.deletion_refused' && e.userId === owner.userId,
      ),
    ).toMatchObject([{ reason: 'disabled_account', data: { actor: 'self' } }]);

    expect((supportFailure as AccountStepError).failedSteps).toEqual(['hooks']);

    // Only support's erasure began: the owner's call took nothing over.
    expect(
      t.audit.events.filter((e) => e.type === 'account.deletion_started').map((e) => e.data),
    ).toEqual([{ actor: ACTOR }]);

    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'member' });

    expect(
      await t.auth.accounts.delete({
        userId: owner.userId,
        actor: ACTOR,
        scopes: transfer,
        requestId: erasureId(supportFailure),
      }),
    ).toEqual({ result: 'deleted' });

    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'owner' });
  });

  it('refuses decisions for an account closed for deletion with no id, and finishes it without them', async () => {
    // Closed with reason `deletion` before the upgrade: no request id.
    const t = membershipApp();
    const owner = await t.member('owner');
    const heir = await t.member('admin');

    await t.stores.users.disableAccount?.(owner.userId, {
      disabledAt: t.clock.now(),
      reason: 'deletion',
      actor: ACTOR,
    });

    for (const requestId of [undefined, ''.padEnd(22, 'a')])
      expect(
        await t.auth.accounts.delete({
          userId: owner.userId,
          actor: ACTOR,
          scopes: { [SCOPE]: { action: 'delete-scope' } },
          ...(requestId === undefined ? {} : { requestId }),
        }),
      ).toEqual({ result: 'erasure_in_progress' });

    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'admin' });

    expect(await t.auth.accounts.delete({ userId: owner.userId, actor: ACTOR })).toEqual({
      result: 'deleted',
    });

    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'admin' });
  });

  it('a joiner without decisions beside a slow first run leaves one correct end state', async () => {
    const jobs: AccountDeletionJob[] = [];
    const t = membershipApp({}, graceConfig(jobs));
    const owner = await t.member('owner');
    const heir = await t.member('member');

    await t.auth.accounts.requestDeletion({
      session: owner.session,
      scopes: { [SCOPE]: { action: 'transfer', to: heir.userId } },
      meta: meta(),
    });

    const job = jobs[0] as AccountDeletionJob;
    const changeRole = t.store.changeRole.bind(t.store);
    let entered: () => void = () => undefined;
    let release: () => void = () => undefined;

    const inside = new Promise<void>((resolve) => {
      entered = resolve;
    });

    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });

    // The job's hooks hand the scope over, then stall: slow, not failed.
    t.store.changeRole = async (input) => {
      const changed = await changeRole(input);

      entered();
      await gate;

      return changed;
    };

    t.clock.advance(7 * DAY);

    const first = t.auth.jobs.processAccountDeletion(job);

    await inside;
    t.store.changeRole = changeRole;

    const joined = await t.auth.accounts.delete({ userId: owner.userId, actor: ACTOR });

    release();

    const results = [joined, await first].map((r) => r.result).sort();

    // One run deletes the row and writes the record; the other finds it gone.
    expect(results).toEqual(['deleted', 'missing']);
    expect(await t.stores.users.findById(owner.userId)).toBeNull();
    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'owner' });
    expect(await t.store.findMember(SCOPE, owner.userId)).toBeNull();
    expect(t.audit.types().filter((type) => type === 'account.deleted')).toHaveLength(1);
    expect(t.audit.types()).not.toContain('account.deletion_refused');
  });

  it('a joiner without decisions while the first run has not handed a scope over answers last_admin', async () => {
    const jobs: AccountDeletionJob[] = [];
    const t = membershipApp({}, graceConfig(jobs));
    const owner = await t.member('owner');
    const heir = await t.member('member');

    await t.auth.accounts.requestDeletion({
      session: owner.session,
      scopes: { [SCOPE]: { action: 'transfer', to: heir.userId } },
      meta: meta(),
    });

    const job = jobs[0] as AccountDeletionJob;
    const changeRole = t.store.changeRole.bind(t.store);
    let entered: () => void = () => undefined;
    let release: () => void = () => undefined;

    const inside = new Promise<void>((resolve) => {
      entered = resolve;
    });

    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });

    // The job stalls before its handover is written.
    t.store.changeRole = async (input) => {
      entered();
      await gate;

      return changeRole(input);
    };

    t.clock.advance(7 * DAY);

    const first = t.auth.jobs.processAccountDeletion(job);

    await inside;

    expect(await t.auth.accounts.delete({ userId: owner.userId, actor: ACTOR })).toEqual({
      result: 'last_admin',
      scopes: [SCOPE],
    });

    release();
    t.store.changeRole = changeRole;

    expect(await first).toEqual({ result: 'deleted' });
    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'owner' });
    expect(t.audit.types().filter((type) => type === 'account.deleted')).toHaveLength(1);
  });

  it("never lets a job finish an erasure support began, even with support's id", async () => {
    const t = membershipApp();
    const owner = await t.member('owner');
    const heir = await t.member('member');
    const transfer = { [SCOPE]: { action: 'transfer' as const, to: heir.userId } };
    const changeRole = t.store.changeRole.bind(t.store);

    t.store.changeRole = async () => {
      throw new Error('store down');
    };

    const failed: unknown = await t.auth.accounts
      .delete({ userId: owner.userId, actor: ACTOR, scopes: transfer })
      .catch((error: unknown) => error);

    t.store.changeRole = changeRole;

    // A job built from support's error, with the opposite decision.
    expect(
      await t.auth.jobs.processAccountDeletion({
        userId: owner.userId,
        deleteAt: t.clock.now(),
        requestId: erasureId(failed),
        scopes: { [SCOPE]: { action: 'delete-scope' } },
      }),
    ).toEqual({ result: 'not_pending' });

    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'member' });
    expect(t.audit.types()).not.toContain('account.deleted');

    expect(
      await t.auth.accounts.delete({
        userId: owner.userId,
        actor: ACTOR,
        scopes: transfer,
        requestId: erasureId(failed),
      }),
    ).toEqual({ result: 'deleted' });

    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'owner' });
  });

  it('reserves the actor self for the owner, and writes nothing', async () => {
    const t = membershipApp();
    const owner = await t.member('owner');
    const rows = t.audit.events.length;

    for (const scopes of [undefined, { [SCOPE]: { action: 'delete-scope' as const } }])
      expect(
        await t.auth.accounts.delete({
          userId: owner.userId,
          actor: 'self',
          ...(scopes ? { scopes } : {}),
        }),
      ).toEqual({ result: 'actor_reserved' });

    expect(t.audit.events.length).toBe(rows);
    expect((await t.auth.accounts.status(owner.userId)).disabled).toBe(false);
    expect(await t.store.findMember(SCOPE, owner.userId)).toMatchObject({ role: 'owner' });
  });

  it('reads a ref of null from a custom store as no id, so it never matches a call that names none', async () => {
    const t = membershipApp();
    const owner = await t.member('owner');
    const heir = await t.member('admin');
    const users = t.stores.users;
    const findDisabled = users.findDisabled?.bind(users);

    await users.disableAccount?.(owner.userId, {
      disabledAt: t.clock.now(),
      reason: 'deletion',
      actor: ACTOR,
    });

    // A store of the app's own that writes NULL for "no id" and reads it back.
    users.findDisabled = async (id) => {
      const state = (await findDisabled?.(id)) ?? null;

      return state && ({ ...state, ref: null } as unknown as typeof state);
    };

    expect(
      await t.auth.accounts.delete({
        userId: owner.userId,
        actor: ACTOR,
        scopes: { [SCOPE]: { action: 'delete-scope' } },
      }),
    ).toEqual({ result: 'erasure_in_progress' });

    expect(await t.store.findMember(SCOPE, heir.userId)).toMatchObject({ role: 'admin' });
    expect(await t.stores.users.findById(owner.userId)).not.toBeNull();
  });

  it('checks the id it is given', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    for (const requestId of ['', 'a\nb', 'x'.repeat(256), 1])
      await expect(
        t.auth.accounts.delete({
          userId: session.userId,
          actor: ACTOR,
          requestId: requestId as never,
        }),
      ).rejects.toThrow(AuthConfigError);
  });
});

describe('a user store without the deletion request id', () => {
  it('names the setting to add, and enable still keeps an account closed for deletion', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const users = t.stores.users;

    await users.disableAccount?.(session.userId, {
      disabledAt: t.clock.now(),
      reason: 'deletion',
      actor: null,
    });

    (users as { transitionDisabled?: unknown }).transitionDisabled = undefined;

    const thrown: unknown = await t.auth.accounts
      .delete({ userId: session.userId, actor: ACTOR })
      .catch((error: unknown) => error);

    expect(thrown).toBeInstanceOf(AuthConfigError);
    expect((thrown as Error).message).toMatch(/fields\.disabledRef/u);
    expect((thrown as Error).message).toMatch(/columns\.disabledRef/u);

    expect(await t.auth.accounts.enable({ userId: session.userId, actor: ACTOR })).toEqual({
      result: 'deletion_in_progress',
    });

    expect((await users.findDisabled?.(session.userId))?.reason).toBe('deletion');
  });

  it('names what else is missing', async () => {
    const t = setup();
    const { session } = await t.signedInUser();

    (t.stores.users as { deleteUser?: unknown }).deleteUser = undefined;
    (t.stores.users as { transitionDisabled?: unknown }).transitionDisabled = undefined;

    await expect(t.auth.accounts.delete({ userId: session.userId, actor: ACTOR })).rejects.toThrow(
      /missing: transitionDisabled, deleteUser/u,
    );
  });
});
