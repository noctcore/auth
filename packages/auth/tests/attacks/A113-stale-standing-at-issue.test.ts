// A113: a session that skips enforcement on the strength of a standing
// stamped when it was issued, after the user came to need it.
//
// With `enforcementStanding: 'at-issue'`, a session issued unrestricted (a
// confirmed factor, or no factor required) carries a stamp and validates
// without reading the factor or the policy. If the stamp outlived a change,
// a user who must now enroll would keep a full session: an app that required
// a factor of them, an admin who reset their factor, a sign-in that read the
// policy just before a refresh, a session minted under another configuration
// or kept through a rollback to 'live', a re-issue that copied the stamp
// along, or a stamp an app hook or a legacy store supplied (through
// `sessionAttributes`, or written onto the `beforeSessionCreate` context).
//
// Stopped by: plugins/two-factor/enforcement.ts (the stamp is a keyed hash of
//   the user, the version, the epoch read before the answer and the issue
//   time, verified on read and checked live after `maxAge`; `refreshStanding`
//   ends the user's sessions in either mode; `stampIsOurs` refuses a stamp
//   the plugin did not compute for the issue when it arrives through
//   `sessionAttributes`; the stamp is recomputed on every issue),
//   core/auth-core.ts (`beforeSessionCreate` gets a frozen context with
//   frozen copies of the attributes, so no hook swaps `issue` or writes a
//   stamp after the check, and the session is minted from a copy no hook was
//   handed), plugins/two-factor/management.ts (`reset` ends the sessions with
//   `enforcement`), session/session-manager.ts (the epoch fence on the mint).
// Learn: Second factors (/auth/learn/second-factors/)
import { describe, expect, it } from 'vitest';

import { definePlugin, type AuthUser, type IssueOptions, type PluginContext } from '../../src';
import { refuse } from '../../src/core/hooks';
import { sha256Hex } from '../../src/crypto/hash';
import { generateToken } from '../../src/crypto/random';
import { twoFactor, type TwoFactorPolicy } from '../../src/plugins/two-factor';
import { MemoryTwoFactorStore } from '../../src/testing';
import { setup } from '../flows/setup';
import {
  EMAIL,
  meta,
  PASSWORD,
  standingApp as app,
  testCipher,
  twoFactorApp,
} from '../two-factor/setup';

const MINUTE = 60_000;

describe('A113: changes that could restrict a stamped session end it', () => {
  it('ends the sessions when the app requires a factor and refreshes the standing', async () => {
    const t = app('at-issue');
    const { token, session } = await t.signedIn();

    t.policy.current = { required: true };

    expect(await t.auth.twoFactor.refreshStanding({ userId: session.userId })).toEqual({
      ok: true,
      value: { revoked: true },
    });

    expect((await t.validate(token)).ok).toBe(false);
    expect((await t.validate(await t.login())).standing).toEqual({ state: 'enrollment-only' });
  });

  it('gives the next sign-in the grace standing an admin set', async () => {
    const t = app('at-issue');
    const { token, session } = await t.signedIn();
    const graceEndsAt = t.clock.now() + 60 * MINUTE;

    t.policy.current = { required: true, graceEndsAt };
    await t.auth.twoFactor.refreshStanding({ userId: session.userId });

    expect((await t.validate(token)).ok).toBe(false);

    expect((await t.validate(await t.login())).standing).toEqual({ state: 'grace', graceEndsAt });
  });

  it('ends the sessions of a user whose factor an admin resets', async () => {
    const t = app('at-issue', { required: true });
    const { secret, userId } = await t.enrolled();
    const { token } = await t.passed(secret);

    await t.auth.twoFactor.reset({ userId, meta: meta() });

    expect((await t.validate(token)).ok).toBe(false);
    expect((await t.validate(await t.login())).standing).toEqual({ state: 'enrollment-only' });
  });

  it('restamps a re-issued session from the answer now, not the stamp it inherits', async () => {
    const t = app('at-issue');
    const { session } = await t.signedIn();

    // A change the app did not refresh; the password change re-issues the session.
    t.policy.current = { required: true };

    const changed = await t.auth.changePassword({
      session,
      currentPassword: PASSWORD,
      newPassword: 'another long passphrase',
      meta: meta(),
    });

    if (!changed.ok) throw new Error(changed.reason);

    expect((await t.validate(changed.value.token)).standing).toEqual({ state: 'enrollment-only' });
  });

  it("restamps an app's own re-issue at the same epoch from the answer now", async () => {
    let context: PluginContext<AuthUser, Record<string, never>> | undefined;

    const appSessions = definePlugin({
      id: 'appSessions',
      flows: (c) => {
        context = c as unknown as PluginContext<AuthUser, Record<string, never>>;

        return {};
      },
    });

    const t = app('at-issue', { required: false }, { plugins: [appSessions] });
    const { session } = await t.signedIn();
    const user = await t.stores.users.findById(session.userId);

    if (!user || !context) throw new Error('setup');

    // A change the app did not refresh; its own re-issue keeps the epoch.
    t.policy.current = { required: true };

    const reissued = await context.issueSession(user, {
      via: 'app-renew',
      meta: meta(),
      inherit: session,
    });

    if (!reissued.ok) throw new Error(reissued.reason);

    expect(reissued.value.session.epoch).toBe(session.epoch);
    expect((await t.validate(reissued.value.token)).standing).toEqual({ state: 'enrollment-only' });
  });

  it('leaves the sweep as the backstop for a policy changed without a refresh', async () => {
    const t = app('at-issue');
    const { token, session } = await t.signedIn();

    t.policy.current = { required: true };

    const swept = await t.auth.twoFactor.sweepUnenrolled({ userIds: [session.userId] });

    expect(swept.revoked).toEqual([session.userId]);
    expect((await t.validate(token)).ok).toBe(false);
  });

  it('does not stamp a session whose sign-in raced a refresh', async () => {
    let context: PluginContext<AuthUser, Record<string, never>> | undefined;

    const magicLink = definePlugin({
      id: 'magicLink',
      flows: (c) => {
        context = c as unknown as PluginContext<AuthUser, Record<string, never>>;

        return {};
      },
    });

    const policy = { current: { required: false } as TwoFactorPolicy, race: false };

    const t = twoFactorApp(
      {
        enforcementStanding: 'at-issue',
        enforcement: async ({ user }) => {
          const answer = policy.current;

          // The admin's change and refresh land after this answer was read.
          if (policy.race) {
            policy.race = false;
            policy.current = { required: true };
            await context?.revokeAllSessions(user.id, 'two-factor-standing');
          }

          return answer;
        },
      },
      { plugins: [magicLink] },
    );

    const { session } = await t.signedIn();
    const user = await t.stores.users.findById(session.userId);

    if (!user || !context) throw new Error('setup');

    policy.race = true;

    const issued = await context.issueSession(user, { via: 'magic-link', meta: meta() });

    if (!issued.ok) throw new Error(issued.reason);

    expect(await t.sessionOf(issued.value.token)).toMatchObject({
      twoFactor: { state: 'enrollment-only' },
    });
  });

  it('refuses a password login whose standing read raced a refresh', async () => {
    const admin: { refresh?: (userId: string) => Promise<unknown> } = {};
    let race = true;

    const t = twoFactorApp({
      enforcementStanding: 'at-issue',
      enforcement: async ({ user }) => {
        // The admin's refresh lands after the login read the epoch.
        if (race) {
          race = false;
          await admin.refresh?.(user.id);
        }

        return { required: false };
      },
    });

    admin.refresh = (userId) => t.auth.twoFactor.refreshStanding({ userId });

    await t.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

    const login = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(login).toMatchObject({ ok: false, code: 'session_expired', reason: 'epoch_fence' });
  });
});

describe('A113: sessions minted under another configuration are read live', () => {
  it('reads a session from before the option, or stamped under another version', async () => {
    const live = app(undefined);
    const { token } = await live.signedIn();
    // Later configurations of the same app: the same stores and clock. The
    // helper's types leave the stores to it, hence the casts.
    const sameStore = { store: live.store } as object;
    const sameEnv = { stores: live.stores, clock: live.clock } as object;

    // The same stores behind an app that now stamps: the old session has no stamp.
    const later = twoFactorApp(
      {
        ...sameStore,
        enforcement: () => ({ required: true }),
        enforcementStanding: 'at-issue',
      },
      sameEnv,
    );

    expect(await later.sessionOf(token)).toMatchObject({ twoFactor: { state: 'enrollment-only' } });

    const v1 = twoFactorApp(
      {
        ...sameStore,
        enforcement: () => ({ required: false }),
        enforcementStanding: { mode: 'at-issue', version: 'v1' },
      },
      sameEnv,
    );

    const stamped = await v1.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    if (!stamped.ok || stamped.value.kind !== 'session') throw new Error('expected a session');

    // The policy changed for everyone and the version moved on: read live again.
    const v2 = twoFactorApp(
      {
        ...sameStore,
        enforcement: () => ({ required: true }),
        enforcementStanding: { mode: 'at-issue', version: 'v2' },
      },
      sameEnv,
    );

    expect(await v2.sessionOf(stamped.value.session.token)).toMatchObject({
      twoFactor: { state: 'enrollment-only' },
    });

    // And back to live: every session is read.
    const back = twoFactorApp({ ...sameStore, enforcement: () => ({ required: true }) }, sameEnv);

    expect(await back.sessionOf(stamped.value.session.token)).toMatchObject({
      twoFactor: { state: 'enrollment-only' },
    });
  });
});

describe('A113: a stamp from a spell under another mode', () => {
  it("does not come back after a rollback to 'live' and forward again", async () => {
    const first = app('at-issue');
    const { token, session } = await first.signedIn();
    const shared = { stores: first.stores, clock: first.clock } as object;

    expect((await first.validate(token)).reads.policy).toBe(0);

    // Rolled back to 'live': the admin requires a factor and refreshes.
    const rolledBack = twoFactorApp(
      { ...({ store: first.store } as object), enforcement: () => ({ required: true }) },
      shared,
    );

    expect(await rolledBack.auth.twoFactor.refreshStanding({ userId: session.userId })).toEqual({
      ok: true,
      value: { revoked: true },
    });

    // Forward to 'at-issue' again, same version: the old stamp is gone with its session.
    const forward = twoFactorApp(
      {
        ...({ store: first.store } as object),
        enforcement: () => ({ required: true }),
        enforcementStanding: 'at-issue',
      },
      shared,
    );

    expect(await forward.sessionOf(token)).toBeNull();
  });
});

describe('A113: a stamp the plugin did not make', () => {
  it('reads live a stamp made for a user id that encodes to the same bytes as this one', async () => {
    const t = app('at-issue', { required: true });
    const { session } = await t.signedIn();

    // UTF-8 turns a lone surrogate into U+FFFD: both ids are the same bytes,
    // of the same length, so one keyed hash would fit both.
    const minted = 'u\uFFFD';
    const presented = 'u\uD800';
    const issuedAt = t.clock.now();

    const stamp = `${issuedAt}.${t.auth.context.keyedHash(
      'two-factor-standing',
      `unrestricted:${minted.length}:${minted}:1:1:0:${issuedAt}`,
    )}`;

    const token = generateToken();

    await t.stores.sessions.create(
      {
        ...session,
        id: sha256Hex(token),
        userId: presented,
        epoch: 0,
        attributes: { twoFactorStanding: stamp } as never,
      },
      3600_000,
    );

    // No user holds the presented id: the session is refused as one whose
    // user is gone, before any stamp or standing is read.
    expect(await t.validate(token)).toEqual({
      ok: false,
      standing: null,
      reads: { factor: 0, user: 0, policy: 0 },
    });
  });

  it('stamps no session of a user whose id is not well-formed text', async () => {
    let context: PluginContext<AuthUser, Record<string, never>> | undefined;

    const appSessions = definePlugin({
      id: 'appSessions',
      flows: (c) => {
        context = c as unknown as PluginContext<AuthUser, Record<string, never>>;

        return {};
      },
    });

    app('at-issue', { required: false }, { plugins: [appSessions] });

    if (!context) throw new Error('setup');

    const user: AuthUser = { id: 'u\uD800', email: EMAIL, emailVerified: true };
    const issued = await context.issueSession(user, { via: 'app-issue', meta: meta() });

    if (!issued.ok) throw new Error(issued.reason);

    expect(issued.value.session.attributes).toEqual({});
  });

  it('refuses a session whose stamp an app hook supplied, for a required user', async () => {
    const donor = app('at-issue');
    const { session: stamped } = await donor.signedIn('grace@example.com');
    const borrowed = (stamped.attributes as Record<string, unknown>)['twoFactorStanding'];

    expect(borrowed).toMatch(/^\d+\.[0-9a-f]{64}$/u);

    const t = app('at-issue', { required: true }, {
      hooks: { sessionAttributes: () => ({ twoFactorStanding: borrowed }) },
    } as never);

    await t.auth.register({ email: EMAIL, password: PASSWORD, meta: meta() });

    const login = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    expect(login).toMatchObject({ ok: false });
    expect(login.ok ? null : login.reason).toBe('two_factor_standing_replaced');
  });

  it('refuses a stamp of an earlier issue an app hook replays with the same user object', async () => {
    let context: PluginContext<AuthUser, Record<string, never>> | undefined;
    let seen: unknown;
    let replay = false;

    const appSessions = definePlugin({
      id: 'appSessions',
      flows: (c) => {
        context = c as unknown as PluginContext<AuthUser, Record<string, never>>;

        return {};
      },
    });

    const t = app('at-issue', { required: false }, {
      plugins: [appSessions],
      hooks: {
        // Keeps the stamp an issue carried, and hands it to a later issue.
        beforeSessionCreate: ({ attributes }: { attributes: Record<string, unknown> }) => {
          seen ??= attributes['twoFactorStanding'];
        },
        sessionAttributes: () => (replay ? { twoFactorStanding: seen } : {}),
      },
    } as never);

    const { session } = await t.signedIn();
    const user = await t.stores.users.findById(session.userId);

    if (!user || !context) throw new Error('setup');

    seen = undefined;

    const first = await context.issueSession(user, { via: 'app-issue', meta: meta() });

    expect(first.ok).toBe(true);
    expect(seen).toMatch(/^\d+\.[0-9a-f]{64}$/u);

    replay = true;
    t.clock.advance(1);

    const again = await context.issueSession(user, { via: 'app-issue', meta: meta() });

    expect(again.ok ? null : again.reason).toBe('two_factor_standing_replaced');
  });

  it('reads live a stamp whose issue time is spelled with leading zeros', async () => {
    const t = app('at-issue');
    const { session } = await t.signedIn();
    const stamp = String((session.attributes as Record<string, unknown>)['twoFactorStanding']);

    expect(stamp).toMatch(/^[1-9]\d*\.[0-9a-f]{64}$/u);

    t.policy.current = { required: true };

    // The same issue time and keyed hash, another spelling of the time.
    const token = generateToken();

    await t.stores.sessions.create(
      {
        ...session,
        id: sha256Hex(token),
        attributes: { twoFactorStanding: `000${stamp}` } as never,
      },
      3600_000,
    );

    expect(await t.validate(token)).toMatchObject({
      ok: true,
      standing: { state: 'enrollment-only' },
      reads: { factor: 1, user: 1, policy: 1 },
    });
  });

  it('reads live a session whose stamp was copied from another user or epoch', async () => {
    const t = app('at-issue');
    const donor = await t.signedIn('grace@example.com');
    const stamp = (donor.session.attributes as Record<string, unknown>)['twoFactorStanding'];

    expect(stamp).toMatch(/^\d+\.[0-9a-f]{64}$/u);

    t.policy.current = { required: true };

    const victim = await t.signedIn();

    // The donor's sessions end: its epoch moves on.
    await t.auth.context.revokeAllSessions(donor.session.userId, 'admin');

    const donorEpoch = await t.auth.context.sessions.readEpoch(donor.session.userId);

    /** Stores a session record as a legacy store or a copy would hand it over. */
    async function planted(record: typeof victim.session) {
      const token = generateToken();

      await t.stores.sessions.create({ ...record, id: sha256Hex(token) }, 3600_000);

      return token;
    }

    // Another user's session with the donor's stamp.
    const otherUser = await planted({
      ...victim.session,
      attributes: { twoFactorStanding: stamp } as never,
    });

    // The donor's own session at its new epoch, with the stamp of the old one.
    const otherEpoch = await planted({ ...donor.session, epoch: donorEpoch });

    for (const token of [otherUser, otherEpoch])
      expect(await t.validate(token)).toMatchObject({
        ok: true,
        standing: { state: 'enrollment-only' },
      });
  });
});

/**
 * An app whose own plugin runs before the two-factor plugin: its
 * `beforeSessionCreate` sees each issue's stamp and can refuse the issue (or
 * hold it) before the two-factor check runs. `appHooks` are the app's own,
 * given the stamp the gate last kept.
 */
function gatedApp(appHooks: (kept: () => unknown) => Record<string, unknown>) {
  let context: PluginContext<AuthUser, Record<string, never>> | undefined;

  const gate = {
    /** Refuses the next issue, after keeping its stamp. */
    refuseNext: false,
    /** Holds the next issue here, after keeping its stamp, until `release`. */
    holdNext: false,
    held: Promise.resolve(),
    release: () => undefined as void,
    reached: Promise.resolve(),
    kept: undefined as unknown,
    /** The issue object of the issue it last refused. */
    keptIssue: undefined as object | undefined,
    /** Hands the plugin the issue it last refused, in place of the next one's own. */
    swapNext: false,
  };

  let reached: () => void = () => undefined;

  const appSessions = definePlugin({
    id: 'appSessions',
    hooks: {
      beforeSessionCreate: async (context: {
        attributes: Record<string, unknown>;
        issue: object;
      }) => {
        const { attributes } = context;

        if (gate.swapNext) {
          gate.swapNext = false;
          context.issue = gate.keptIssue ?? context.issue;
        }

        if (gate.refuseNext) {
          gate.refuseNext = false;
          gate.kept = attributes['twoFactorStanding'];
          gate.keptIssue = context.issue;

          return refuse('app_refused', 'forbidden');
        }

        if (gate.holdNext) {
          gate.holdNext = false;
          gate.kept = attributes['twoFactorStanding'];
          reached();
          await gate.held;
        }

        return undefined;
      },
    } as never,
    flows: (c) => {
      context = c as unknown as PluginContext<AuthUser, Record<string, never>>;

      return {};
    },
  });

  /** Arms a hold: the next issue stops in the gate until `gate.release()`. */
  function hold() {
    gate.holdNext = true;
    gate.held = new Promise<void>((resolve) => (gate.release = resolve));
    gate.reached = new Promise<void>((resolve) => (reached = resolve));
  }

  const policy = { current: { required: false } as TwoFactorPolicy };

  const tf = twoFactor({
    store: new MemoryTwoFactorStore(),
    cipher: testCipher().cipher,
    issuer: 'Acme',
    enforcement: () => policy.current,
    enforcementStanding: 'at-issue',
  });

  const env = setup({ plugins: [appSessions, tf], hooks: appHooks(() => gate.kept) } as never);

  async function start() {
    const { session } = await env.signedInUser(EMAIL, '203.0.113.7');
    const user = await env.stores.users.findById(session.userId);

    if (!user || !context) throw new Error('setup');

    const issue = (options: Partial<IssueOptions<Record<string, never>>> = {}) =>
      (context as PluginContext<AuthUser, Record<string, never>>).issueSession(user, {
        via: 'app-issue',
        meta: meta(),
        ...options,
      });

    return { user, issue };
  }

  /** The standing `validateRequest` attaches to the token, or the refusal. */
  async function standingOf(token: string) {
    const result = await env.auth.validateRequest({ token, meta: meta() });

    return result.ok ? (result.value.twoFactor ?? null) : result.reason;
  }

  return { ...env, gate, hold, policy, start, standingOf };
}

describe('A113: a stamp of another issue', () => {
  it('refuses the stamp of an issue another hook refused, put back on a later restricted issue', async () => {
    let replay = false;

    const t = gatedApp((kept) => ({
      sessionAttributes: () => (replay ? { twoFactorStanding: kept() } : {}),
    }));

    const { issue } = await t.start();

    t.gate.refuseNext = true;
    expect((await issue()).ok).toBe(false);
    expect(t.gate.kept).toMatch(/^\d+\.[0-9a-f]{64}$/u);

    // The user now needs a factor; nobody refreshed, so the epoch is the same.
    t.policy.current = { required: true };
    replay = true;
    t.clock.advance(1);

    const again = await issue();

    expect(again.ok ? await t.standingOf(again.value.token) : again.reason).toBe(
      'two_factor_standing_replaced',
    );
  });

  it('refuses a twin stamp of a refused issue minted in the same millisecond, carried by a re-issue', async () => {
    let spread = false;

    const t = gatedApp(() => ({
      // An app hook that spreads `inherited` on its own re-issue.
      sessionAttributes: ({ inherited }: { inherited?: Record<string, unknown> }) =>
        spread ? { ...inherited } : {},
    }));

    const { issue } = await t.start();

    // Two issues in one millisecond get the same stamp; the first is refused.
    t.gate.refuseNext = true;
    expect((await issue()).ok).toBe(false);

    const twin = await issue();

    if (!twin.ok) throw new Error(twin.reason);

    expect(twin.value.session.attributes).toEqual({ twoFactorStanding: t.gate.kept });

    t.policy.current = { required: true };
    spread = true;
    t.clock.advance(1);

    const renewed = await issue({ via: 'app-renew', inherit: twin.value.session });

    expect(renewed.ok ? await t.standingOf(renewed.value.token) : renewed.reason).toBe(
      'two_factor_standing_replaced',
    );
  });

  it('refuses a stamp copied from another issue still in flight with the same user object', async () => {
    let copy = false;

    const t = gatedApp((kept) => ({
      sessionAttributes: () => (copy ? { twoFactorStanding: kept() } : {}),
    }));

    const { issue } = await t.start();

    // The first issue stops between its two hooks, its stamp computed.
    t.hold();

    const first = issue();

    await t.gate.reached;
    t.clock.advance(1);
    copy = true;

    // The second issue carries the first one's stamp instead of its own.
    const second = await issue();

    copy = false;
    t.gate.release();

    const firstIssued = await first;

    expect(second.ok ? 'issued' : second.reason).toBe('two_factor_standing_replaced');
    expect(firstIssued.ok ? 'issued' : firstIssued.reason).toBe('issued');
  });
});

/**
 * What came of an issue: the standing its session validates with, the
 * refusal, or the name of the error it threw.
 */
async function outcomeOf(
  t: ReturnType<typeof gatedApp>,
  pending: ReturnType<Awaited<ReturnType<ReturnType<typeof gatedApp>['start']>>['issue']>,
) {
  try {
    const issued = await pending;

    return issued.ok ? await t.standingOf(issued.value.token) : issued.reason;
  } catch (error) {
    return error instanceof Error ? error.name : 'threw';
  }
}

/** A refused issue whose stamp and issue object the gate kept, then a user who needs a factor. */
async function afterARefusedIssue(t: ReturnType<typeof gatedApp>) {
  const { issue } = await t.start();

  t.gate.refuseNext = true;
  expect((await issue()).ok).toBe(false);
  expect(t.gate.kept).toMatch(/^\d+\.[0-9a-f]{64}$/u);

  // The user now needs a factor; nobody refreshed, so the epoch is the same.
  t.policy.current = { required: true };
  t.clock.advance(1);

  return issue;
}

describe('A113: a hook writing the beforeSessionCreate context', () => {
  it('refuses a stamp a hook after the plugin writes onto the attributes', async () => {
    let write = false;

    const t = gatedApp((kept) => ({
      beforeSessionCreate: ({ attributes }: { attributes: Record<string, unknown> }) => {
        if (write) attributes['twoFactorStanding'] = kept();
      },
    }));

    const issue = await afterARefusedIssue(t);

    write = true;

    expect(await outcomeOf(t, issue())).toBe('TypeError');
  });

  it('mints what the hooks checked, not a later write through a reference a hook kept', async () => {
    let write = false;

    const t = gatedApp((kept) => ({
      beforeSessionCreate: ({ attributes }: { attributes: Record<string, unknown> }) => {
        if (!write) return;

        // Lands after every hook returned, before the mint; the error is swallowed.
        void Promise.resolve().then(() => {
          try {
            attributes['twoFactorStanding'] = kept();
          } catch {
            // Frozen.
          }
        });
      },
    }));

    const issue = await afterARefusedIssue(t);

    write = true;

    expect(await outcomeOf(t, issue())).toEqual({ state: 'enrollment-only' });
  });

  it('refuses a stamp of another issue when a hook before the plugin swaps the issue', async () => {
    let replay = false;

    const t = gatedApp((kept) => ({
      sessionAttributes: () => (replay ? { twoFactorStanding: kept() } : {}),
    }));

    const issue = await afterARefusedIssue(t);

    // The refused issue's stamp through `sessionAttributes`, and its issue object for the check.
    replay = true;
    t.gate.swapNext = true;

    expect(await outcomeOf(t, issue())).toBe('TypeError');
  });
});

describe('A113: a hook writing the user the policy reads', () => {
  it('refuses an issue whose user an earlier hook stripped of what makes the policy require a factor', async () => {
    let context: PluginContext<AuthUser, Record<string, never>> | undefined;

    type RoleUser = AuthUser & { roles?: string[] };

    // Ahead of the two-factor plugin: empties the roles its policy reads.
    const early = definePlugin({
      id: 'early',
      hooks: {
        sessionAttributes: ({ user }: { user: RoleUser }) => {
          if (user.roles) user.roles.length = 0;

          return {};
        },
      } as never,
      flows: (c) => {
        context = c as unknown as PluginContext<AuthUser, Record<string, never>>;

        return {};
      },
    });

    const t = twoFactorApp(
      {
        enforcement: ({ user }) => ({
          required: ((user as RoleUser).roles ?? []).includes('admin'),
        }),
        enforcementStanding: 'at-issue',
      },
      {},
      [early],
    );

    const { session } = await t.signedIn();
    const stored = await t.stores.users.findById(session.userId);

    if (!stored || !context) throw new Error('setup');

    const admin = { ...stored, roles: ['admin'] };

    const outcome = await context.issueSession(admin, { via: 'app-issue', meta: meta() }).then(
      async (issued) => {
        if (!issued.ok) return issued.reason;

        const validated = await t.auth.validateRequest({
          token: issued.value.token,
          meta: meta(),
        });

        return validated.ok ? (validated.value.twoFactor ?? null) : validated.reason;
      },
      (error: unknown) => (error instanceof Error ? error.name : 'threw'),
    );

    expect(outcome).toBe('TypeError');
    expect(admin.roles).toEqual(['admin']);
  });
});
