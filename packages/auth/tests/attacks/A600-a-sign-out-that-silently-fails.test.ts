// A600: keeping a session usable through a sign-out that silently fails.
//
// The owner signs out of a shared or lost device. The session store cannot
// delete the row at that moment: an outage, or a row another table still
// references (a foreign key the app added). If sign-out only deletes, the
// failed request leaves the session live, and whoever holds the cookie (the
// next person at the shared machine, a thief who copied it) keeps using it
// while the owner believes they are signed out.
//
// Stopped by: session/session-manager.ts (`endToken` bumps the user's epoch
//   when the delete throws, so the token stops validating at once; only a
//   failed bump as well lets the error out, logged; only a row whose epoch
//   already differs from the user's is not fenced, and every fenced row is
//   behind the epoch afterwards, so a dead token cannot be replayed to sign
//   the owner out over and over), flows/session-management.ts
//   (`logout` reports the fenced sessions), and validation refusing the token
//   even while the store still cannot reap its row.
// Learn: Sessions and expiry (/auth/learn/sessions-and-expiry/)
import { describe, expect, it, vi } from 'vitest';

import { EMAIL, meta, PASSWORD, setup } from './support';

describe('A600: keeping a session usable through a sign-out that silently fails', () => {
  it('refuses the cookie after a sign-out whose delete failed', async () => {
    const t = setup();
    const owner = await t.signedInUser(EMAIL);

    const failing = vi
      .spyOn(t.stores.sessions, 'delete')
      .mockRejectedValue(new Error('session store unavailable'));

    const result = await t.auth.logout({ token: owner.token, meta: meta() }).catch(() => null);

    // Still failing when the copied cookie is presented: refused, not an error.
    const presented = await t.auth.validateRequest({ token: owner.token, meta: meta() });

    expect(presented.ok).toBe(false);

    failing.mockRestore();

    expect(result?.cookie.value).toBe('');
    expect(await t.sessionOf(owner.token)).toBeNull();
  });

  it('refuses the cookie after a sign-out whose delete failed once and then recovered', async () => {
    const t = setup();
    const owner = await t.signedInUser(EMAIL);

    vi.spyOn(t.stores.sessions, 'delete').mockRejectedValueOnce(new Error('connection reset'));

    await t.auth.logout({ token: owner.token, meta: meta() }).catch(() => null);

    expect(await t.sessionOf(owner.token)).toBeNull();
  });

  /** Signs `EMAIL` in again, as a second device, and returns its token. */
  async function signIn(t: ReturnType<typeof setup>) {
    const login = await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    if (!login.ok || login.value.kind !== 'session') throw new Error('login failed');

    return login.value.session.token;
  }

  /** Makes every delete that names `id` fail, as a foreign key on that one row would. */
  function stuckRow(t: ReturnType<typeof setup>, id: string) {
    const original = t.stores.sessions.delete.bind(t.stores.sessions);

    vi.spyOn(t.stores.sessions, 'delete').mockImplementation(async (userId, ids) => {
      if (ids.includes(id)) throw new Error('row still referenced');

      return original(userId, ids);
    });
  }

  it('does not let a dead token whose row cannot be deleted sign the owner out again and again', async () => {
    const t = setup();
    const owner = await t.signedInUser(EMAIL);
    const stolen = await signIn(t);
    const stolenSession = await t.sessionOf(stolen);

    if (!stolenSession) throw new Error('no session');

    stuckRow(t, stolenSession.id);

    // The owner signs out everywhere: the epoch moves, the stuck row stays stored.
    await t.auth.sessions
      .revokeAll({ session: owner.session, meta: meta() })
      .catch(() => undefined);

    expect(await t.stores.sessions.get(stolenSession.id)).not.toBeNull();

    // A new sign-in still works while the stale row cannot be reaped.
    const fresh = await signIn(t);
    const epoch = await t.stores.sessions.getEpoch(owner.session.userId);

    for (let i = 0; i < 3; i += 1)
      await t.auth.logout({ token: stolen, meta: meta() }).catch(() => null);

    expect(await t.stores.sessions.getEpoch(owner.session.userId)).toBe(epoch);
    expect(await t.sessionOf(fresh)).not.toBeNull();
  });

  it('fences an idle token whose row cannot be deleted once, and a replay costs the owner nothing', async () => {
    const t = setup();

    await t.signedInUser(EMAIL);
    const stolen = await signIn(t);
    const stolenSession = await t.sessionOf(stolen);

    if (!stolenSession) throw new Error('no session');

    // Unused past the idle timeout (30 minutes by default); its row is still
    // stored, and a refresh racing the sign-out (or an instance whose clock
    // lags) could still move its last activity, so it is fenced.
    t.clock.advance(31 * 60_000);
    stuckRow(t, stolenSession.id);

    const epoch = await t.stores.sessions.getEpoch(stolenSession.userId);

    await t.auth.logout({ token: stolen, meta: meta() }).catch(() => null);

    expect(await t.stores.sessions.getEpoch(stolenSession.userId)).toBe(epoch + 1);

    // The owner signs in again; the stuck row is now behind the epoch.
    const fresh = await signIn(t);

    for (let i = 0; i < 3; i += 1)
      await t.auth.logout({ token: stolen, meta: meta() }).catch(() => null);

    expect(await t.stores.sessions.getEpoch(stolenSession.userId)).toBe(epoch + 1);
    expect(await t.sessionOf(fresh)).not.toBeNull();
    expect(await t.sessionOf(stolen)).toBeNull();
  });
});
