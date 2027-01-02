// A240: an action set while a session is live.
//
// The account is flagged while its owner (or a thief with the breached
// password) is signed in. If the requirement were stamped on sessions at
// sign-in, or cached per process, every session already open would go on
// as before: the thief keeps the session they have, in this process or in
// another one behind the load balancer, and never meets the forced change.
// The same holds for a session object a request read before the flag and
// hands to a flow after it, and for a sign-in that races the flag.
//
// Stopped by: flows/session-validation.ts (the pending actions are read from
//   the user store on every validation, in the same call as the disabled
//   state, never stored in the session or cached), core/auth-core.ts
//   (`accountStanding`, and `requireActingSession` and `refusePendingActions`,
//   which read them again inside each flow), core/auth-core.ts (`#issue`
//   reads them after the session is minted, so a sign-in answers with an
//   action set while it ran). No session is ended: the next request is
//   confined, the one after the clear is free. Not covered: a request that
//   passed validation before the action was written runs to its end, the
//   way a request past the epoch fence does.
// Learn: Sessions and expiry (/auth/learn/sessions-and-expiry/)
import { describe, expect, it } from 'vitest';

import { createAuth } from '../../src';
import type { StoredSession } from '../../src/ports/stores';
import { plainHasher, recordingMailer } from '../../src/testing';
import { meta, PASSWORD, SECRET, setup } from '../flows/setup';

const EMAIL = 'ada@example.com';
const ACTION = 'change-password';

type Session = StoredSession<Record<string, never>>;

describe('A240: an action set while a session is live', () => {
  it('confines the session on its next request, with no new sign-in, and frees it after the clear', async () => {
    const t = setup();
    const { token, session } = await t.signedInUser(EMAIL);

    expect(await t.sessionOf(token)).not.toHaveProperty('pendingActions');

    await t.auth.accounts.requireAction({ userId: session.userId, action: ACTION });

    expect((await t.sessionOf(token))?.pendingActions).toEqual([ACTION]);

    await t.auth.accounts.clearAction({ userId: session.userId, action: ACTION });

    expect(await t.sessionOf(token)).not.toHaveProperty('pendingActions');
  });

  it('confines the sessions another process validates: nothing is cached per instance', async () => {
    const t = setup();
    const { token, session } = await t.signedInUser(EMAIL);

    // A second instance of the app on the same stores, as behind a load balancer.
    const other = createAuth({
      allowTestHelpers: true,
      stores: t.stores,
      password: { hasher: plainHasher(), breachCheck: false },
      secret: SECRET,
      mailer: recordingMailer(),
      urls: { resetPassword: (reset) => `https://app.example/reset#${reset}` },
      clock: t.clock,
    });

    const before = await other.validateRequest({ token, meta: meta() });

    expect(before.ok && before.value).not.toHaveProperty('pendingActions');

    await t.auth.accounts.requireAction({ userId: session.userId, action: ACTION });

    const after = await other.validateRequest({ token, meta: meta() });

    expect(after.ok && after.value.pendingActions).toEqual([ACTION]);
  });

  it('refuses a session object read before the action, handed to a flow after it', async () => {
    const t = setup();
    const { token, session } = await t.signedInUser(EMAIL);
    const before = (await t.sessionOf(token)) as Session;

    await t.auth.accounts.requireAction({ userId: session.userId, action: 'accept-terms' });

    expect(await t.auth.sessions.revokeOthers({ session: before, meta: meta() })).toEqual({
      ok: false,
      code: 'action_required',
      reason: 'actions_pending',
    });

    expect(t.auth.requireFreshAuth(before).ok).toBe(true);
  });

  it('answers a sign-in that raced the action with it, or confines its session on the next request', async () => {
    for (let round = 0; round < 10; round++) {
      const t = setup();
      const { session } = await t.signedInUser(`ada${round}@example.com`);

      const [login] = await Promise.all([
        t.auth.login({ email: `ada${round}@example.com`, password: PASSWORD, meta: meta() }),
        t.auth.accounts.requireAction({ userId: session.userId, action: ACTION }),
      ]);

      if (!login.ok || login.value.kind !== 'session') throw new Error('login failed');

      expect((await t.sessionOf(login.value.session.token))?.pendingActions).toEqual([ACTION]);
    }
  });

  it('ends no session and writes no revocation row', async () => {
    const t = setup();
    const { token, session } = await t.signedInUser(EMAIL);

    await t.auth.accounts.requireAction({ userId: session.userId, action: ACTION });

    expect(await t.sessionOf(token)).not.toBeNull();

    expect(
      t.audit.events.filter((e) => e.type === 'session.revoked' || e.type === 'sessions.revoked'),
    ).toEqual([]);
  });
});
