// A139: a hook pointing a provider sign-in at another account.
//
// The OAuth plugin hands the user it signs in to hooks of its own
// (`afterRegister`, `secondFactorActive`, `loginChallenge`) and then uses the
// user for the link, the mail and the session. A hook that writes the user's
// id (a buggy one, or a dependency's) would point all of them at another
// account: the attacker's provider subject linked to the victim, and a
// session issued for the victim.
//
// Stopped by: plugins/oauth/linking.ts (`viewOf`: one frozen view per
//   callback, from `readOnlyUser`, for every hook, the link, the mail and
//   the session), core/plugin-context.ts (`readOnlyUser`).
// Learn: Account linking (/auth/learn/account-linking/)
import { describe, expect, it } from 'vitest';

import type { AuthUser } from '../../src';
import { oauthApp } from '../oauth/setup';

/** A hook that tries to move the user it is handed to `victimId`. */
function retarget(user: AuthUser, victimId: string): void {
  try {
    (user as { id: string }).id = victimId;
  } catch {
    // A frozen view refuses the write.
  }
}

describe('A139: a hook pointing a provider sign-in at another account', () => {
  it('keeps a new account and its link when afterRegister writes the user id', async () => {
    const box = { victimId: '' };

    const app = await oauthApp({
      config: { hooks: { afterRegister: ({ user }) => retarget(user, box.victimId) } },
    });

    const victim = await app.passwordUser('ada@example.com');

    box.victimId = victim.userId;
    app.idp.user('mallory', { email: 'mallory@example.com', emailVerified: true });

    const result = await app.signIn('mallory');

    expect(result).toMatchObject({ ok: true, value: { kind: 'session', created: true } });

    expect(
      result.ok && result.value.kind === 'session' && result.value.session.session.userId,
    ).not.toBe(victim.userId);

    expect((await app.store.find('acme', 'mallory'))?.userId).not.toBe(victim.userId);
    expect(await app.store.listByUser(victim.userId)).toEqual([]);
  });

  it('issues the session for the signed-in account when loginChallenge writes the user id', async () => {
    const box = { victimId: '' };

    const app = await oauthApp({
      config: {
        hooks: {
          loginChallenge: ({ user }) => {
            retarget(user, box.victimId);

            return null;
          },
        },
      },
    });

    const victim = await app.passwordUser('ada@example.com');

    box.victimId = victim.userId;
    app.idp.user('mallory', { email: 'mallory@example.com', emailVerified: true });

    const result = await app.signIn('mallory');

    expect(result).toMatchObject({ ok: true, value: { kind: 'session' } });

    expect(
      result.ok && result.value.kind === 'session' && result.value.session.session.userId,
    ).toBe((await app.store.find('acme', 'mallory'))?.userId);

    expect(
      result.ok && result.value.kind === 'session' && result.value.session.session.userId,
    ).not.toBe(victim.userId);
  });

  it('refuses an account the core cannot view, before verifying, hooks or a link', async () => {
    let calls = 0;

    const app = await oauthApp({
      config: {
        hooks: {
          afterRegister: () => {
            calls++;
          },
        },
        logger: { warn: () => undefined, error: () => undefined },
      },
    });

    // A store that hands back a user whose id is not text.
    const create = app.stores.users.create.bind(app.stores.users);

    app.stores.users.create = async (input) => {
      const created = await create(input);

      return created && { ...created, id: 42 as unknown as string };
    };

    app.idp.user('mallory', { email: 'mallory@example.com', emailVerified: true });

    expect(await app.signIn('mallory')).toMatchObject({ ok: false, reason: 'user_id_not_text' });
    expect(calls).toBe(0);
    expect(await app.store.find('acme', 'mallory')).toBeNull();
  });
});
