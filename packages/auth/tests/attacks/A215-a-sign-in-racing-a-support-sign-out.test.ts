// A215: a sign-in racing a support sign-out.
//
// Support ends every session of a user whose account is being taken over
// (`auth.admin.sessions.revokeAll`). The attacker, holding the password, has a
// sign-in under way: it read the account before the call and mints its
// session after. If the call only deleted the rows it found, that session
// would be live once the call returned and support would believe the account
// was signed out. The same for one session ended by handle
// (`admin.sessions.revoke`) while a request touches it: the touch must not
// write the ended row back, and a re-issue of that session already under way
// (reauthenticate, revoke-others, a device-code poll) must not leave its
// replacement live.
//
// Stopped by: flows/admin-sessions.ts (`revokeAll` goes through
//   `SessionManager.revokeAll`: the epoch moves first, so a session minted on
//   the epoch the sign-in read never validates; `revoke` deletes the row
//   through `SessionManager.revoke`, after marking the session ended),
//   core/auth-core.ts (`issueSession` deletes a session minted with `inherit`
//   whose source is marked ended), throttle/throttle.ts (the ended mark),
//   session/session-manager.ts (the mint re-reads the epoch; the touch writes
//   only to a row that still exists).
// Learn: Revocation races and the epoch fence (/auth/learn/revocation-races/)
import { describe, expect, it } from 'vitest';

import { countingHasher, EMAIL, meta, PASSWORD, registered } from './support';
import { deviceApp } from '../device-code/setup';

const ACTOR = 'support-7';

/** A promise and the function that settles it. */
function gate() {
  let open = () => undefined as void;
  const opened = new Promise<void>((resolve) => (open = resolve));

  return { opened, open };
}

/** An app whose password verify reports it was reached and waits for `proceed`. */
async function pausedAtVerify() {
  const { hasher } = countingHasher();
  const reached = gate();
  const proceed = gate();
  let armed = false;

  const t = await registered({
    password: {
      breachCheck: false as const,
      hasher: {
        ...hasher,
        verify: async (hash: string, password: string) => {
          const ok = await hasher.verify(hash, password);

          if (armed) {
            reached.open();
            await proceed.opened;
          }

          return ok;
        },
      },
    },
  });

  const userId = (await t.stores.users.findCredentialByEmail(EMAIL as never))?.id ?? '';

  return { t, userId, reached, proceed, arm: () => (armed = true) };
}

describe('A215: a sign-in racing a support sign-out', () => {
  it('a sign-in that read the account before revokeAll and mints after it gets no live session', async () => {
    const { t, userId, reached, proceed, arm } = await pausedAtVerify();
    const before = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });
    const earlier = before.ok && before.value.kind === 'session' ? before.value.session.token : '';

    arm();

    const racing = t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta('198.51.100.4') });

    await reached.opened;
    await t.auth.admin.sessions.revokeAll({ userId, actor: ACTOR, meta: meta() });
    proceed.open();

    const answer = await racing;
    const token = answer.ok && answer.value.kind === 'session' ? answer.value.session.token : '';
    const epoch = await t.stores.sessions.getEpoch(userId);

    // Read before any validation: a validation would reap a stale row and
    // hide whether the mint let it through.
    for (const stored of await t.stores.sessions.listByUser(userId))
      expect(stored.epoch).toBeLessThan(epoch);

    expect(await t.sessionOf(token)).toBeNull();
    expect(await t.sessionOf(earlier)).toBeNull();
    expect(await t.auth.admin.sessions.list({ userId, actor: ACTOR })).toEqual([]);
  });

  it('a touch racing a revoke by handle does not write the ended session back', async () => {
    const { t, userId } = await pausedAtVerify();
    const login = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });
    const token = login.ok && login.value.kind === 'session' ? login.value.session.token : '';
    const [listed] = await t.auth.admin.sessions.list({ userId, actor: ACTOR });
    const touch = t.stores.sessions.touch.bind(t.stores.sessions);
    const atTouch = gate();
    const revoked = gate();

    t.stores.sessions.touch = async (session) => {
      atTouch.open();
      await revoked.opened;

      return touch(session);
    };

    // Past the touch interval, so validation writes `lastActiveAt`.
    t.clock.advance(120_000);

    const validating = t.auth.validateRequest({ token, meta: meta() });

    await atTouch.opened;

    expect(
      await t.auth.admin.sessions.revoke({ userId, handle: listed?.handle ?? '', actor: ACTOR }),
    ).toEqual({ revoked: true });

    revoked.open();
    await validating;

    expect(await t.stores.sessions.listByUser(userId)).toEqual([]);
    expect(await t.sessionOf(token)).toBeNull();
  });

  it('a step-up of the session already under way when support ends it mints no replacement that survives', async () => {
    const { t, userId, reached, proceed, arm } = await pausedAtVerify();
    const login = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    if (!login.ok || login.value.kind !== 'session') throw new Error('login failed');

    const { session } = login.value.session;
    const handle = t.auth.sessions.handle(session.id);

    arm();

    // The step-up has read the session live and is checking the password.
    const stepUp = t.auth.reauthenticate({ session, password: PASSWORD, meta: meta() });

    await reached.opened;

    expect(await t.auth.admin.sessions.revoke({ userId, handle, actor: ACTOR })).toEqual({
      revoked: true,
    });

    proceed.open();

    const answer = await stepUp;
    const token = answer.ok ? answer.value.token : '';

    expect(answer).toMatchObject({ ok: false, code: 'session_expired' });
    expect(await t.sessionOf(token)).toBeNull();
    expect(await t.stores.sessions.listByUser(userId)).toEqual([]);
  });

  it('signing out the other devices, under way when support ends the session, mints no replacement that survives', async () => {
    const { t, userId } = await pausedAtVerify();
    const login = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    if (!login.ok || login.value.kind !== 'session') throw new Error('login failed');

    const { session } = login.value.session;
    const handle = t.auth.sessions.handle(session.id);
    const findById = t.stores.users.findById.bind(t.stores.users);
    const atRead = gate();
    const revoked = gate();

    // `revokeOthers` reads the session live, then the user, then revokes and re-issues.
    t.stores.users.findById = async (id) => {
      atRead.open();
      await revoked.opened;

      return findById(id);
    };

    const signingOut = t.auth.sessions.revokeOthers({ session, meta: meta() });

    await atRead.opened;

    expect(await t.auth.admin.sessions.revoke({ userId, handle, actor: ACTOR })).toEqual({
      revoked: true,
    });

    t.stores.users.findById = findById;
    revoked.open();

    const answer = await signingOut;
    const token = answer.ok ? answer.value.token : '';

    expect(answer).toMatchObject({ ok: false, code: 'session_expired' });
    expect(await t.sessionOf(token)).toBeNull();
    expect(await t.stores.sessions.listByUser(userId)).toEqual([]);
  });

  it('a device-code login the ended session approved, minting when support ends it, gets no session that survives', async () => {
    const atAdmit = gate();
    const revoked = gate();

    const t = deviceApp({
      credential: 'session',
      overrides: {
        hooks: {
          // Runs after the core read the approving session live, before the mint.
          beforeSessionCreate: async ({ via }) => {
            if (via !== 'device-code') return undefined;

            atAdmit.open();
            await revoked.opened;

            return undefined;
          },
        },
      },
    });

    const owner = await t.user();
    const started = await t.start();

    await t.approve(owner, started.userCode);

    const polling = t.poll(started.deviceCode);

    await atAdmit.opened;

    expect(
      await t.auth.admin.sessions.revoke({
        userId: owner.userId,
        handle: t.auth.sessions.handle(owner.session.id),
        actor: ACTOR,
      }),
    ).toEqual({ revoked: true });

    revoked.open();
    await polling;

    expect(await t.stores.sessions.listByUser(owner.userId)).toEqual([]);
  });
});
