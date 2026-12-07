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
//   failed bump as well lets the error out, logged), flows/session-management.ts
//   (`logout` reports the fenced sessions), and validation refusing the token
//   even while the store still cannot reap its row.
// Learn: Sessions and expiry (/auth/learn/sessions-and-expiry/)
import { describe, expect, it, vi } from 'vitest';

import { EMAIL, meta, setup } from './support';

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
});
