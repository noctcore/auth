// A223: a sign-in racing an account deletion.
//
// The attacker holds the password of an account that is being deleted (by
// support, or by its owner who found the intrusion). Their sign-in read the
// account and checked the password before the deletion started, and mints its
// session after: if the erasure only deleted the sessions it found, that
// session would be live once the deletion returned, for an account that no
// longer exists or is closed for deletion.
//
// Stopped by: flows/account-deletion.ts (the disabled state is written first,
//   then the epoch is moved by the sessions step, and the epoch is never
//   deleted with the row), core/auth-core.ts (every issue pins the epoch, then
//   reads the disabled state, before the mint), session/session-manager.ts
//   (the mint re-reads the epoch and rolls back on a mismatch).
// Learn: Erasure and audit trails (/auth/learn/erasure-and-audit-trails/)
import { describe, expect, it } from 'vitest';

import { graceApp } from '../flows/deletion-setup';
import { countingHasher, EMAIL, meta, PASSWORD } from './support';

const ACTOR = 'support-7';

/** A promise and the function that settles it. */
function gate() {
  let open = () => undefined as void;
  const opened = new Promise<void>((resolve) => (open = resolve));

  return { opened, open };
}

/** An app whose password verify, once armed, reports it was reached and waits. */
async function pausedAtVerify() {
  const { hasher } = countingHasher();
  const reached = gate();
  const proceed = gate();
  let armed = false;

  const t = graceApp({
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

  const { session } = await t.signedInUser(EMAIL);

  return { t, session, reached, proceed, arm: () => (armed = true) };
}

describe('A223: a sign-in racing an account deletion', () => {
  it('a sign-in that checked the password before support deleted the account gets no session', async () => {
    const { t, session, reached, proceed, arm } = await pausedAtVerify();
    const userId = session.userId;

    arm();

    const racing = t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    await reached.opened;

    expect(await t.auth.accounts.delete({ userId, actor: ACTOR, meta: meta() })).toEqual({
      result: 'deleted',
    });

    proceed.open();

    const answer = await racing;
    const token = answer.ok && answer.value.kind === 'session' ? answer.value.session.token : '';

    // Read before any validation: a validation would reap a stale row and
    // hide whether the mint let it through.
    expect(await t.stores.sessions.listByUser(userId)).toEqual([]);
    expect(await t.sessionOf(token)).toBeNull();
  });

  it('a sign-in that checked the password before the owner asked for deletion gets no session', async () => {
    const { t, session, reached, proceed, arm } = await pausedAtVerify();
    const userId = session.userId;

    arm();

    const racing = t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    await reached.opened;

    expect((await t.auth.accounts.requestDeletion({ session, meta: meta() })).ok).toBe(true);

    proceed.open();

    const answer = await racing;
    const token = answer.ok && answer.value.kind === 'session' ? answer.value.session.token : '';

    expect(await t.sessionOf(token)).toBeNull();
    expect(await t.stores.sessions.listByUser(userId)).toEqual([]);

    // And a sign-in after the request is refused while the deletion is pending.
    expect((await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() })).ok).toBe(false);
  });
});
