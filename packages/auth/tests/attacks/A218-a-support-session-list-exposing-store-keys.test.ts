// A218: a support session list exposing store keys.
//
// A support page shows a user's sessions (`auth.admin.sessions.list`) and
// ends one (`admin.sessions.revoke`). If the list, the revoke answer or the
// audit rows carried a session's store key, anyone who sees the page (a
// support agent, a page cached or logged in the browser) would hold the key
// the store files the session under, which the library keeps server-side:
// enough to find that session's row in a leaked store or a store log. The
// handle is an HMAC of the key under a key derived from the server secret,
// so it names the session without giving the key away.
//
// Stopped by: flows/admin-sessions.ts (each summary is built field by field:
//   the public handle, the times, IP and user agent, never `id`, the epoch or
//   the attributes; revoke answers `{ revoked }` only and takes the handle,
//   never a store key; the audit rows carry the user id, the actor and a
//   count).
// Learn: Sessions and expiry (/auth/learn/sessions-and-expiry/)
import { describe, expect, it } from 'vitest';

import { meta, setup } from './support';

const ACTOR = 'support-7';

describe('A218: a support session list exposing store keys', () => {
  it('lists handles and the public fields only, never a store key or a token', async () => {
    const t = setup();
    const first = await t.signedInUser();

    const login = await t.auth.login({
      email: 'ada@example.com',
      password: 'correct horse battery',
      meta: meta('198.51.100.9'),
    });

    if (!login.ok || login.value.kind !== 'session') throw new Error('login failed');

    const userId = first.session.userId;
    const stored = await t.stores.sessions.listByUser(userId);
    const list = await t.auth.admin.sessions.list({ userId, actor: ACTOR, meta: meta() });
    const text = JSON.stringify(list);

    expect(stored).toHaveLength(2);

    for (const session of stored) expect(text).not.toContain(session.id);

    expect(text).not.toContain(first.token);
    expect(text).not.toContain(login.value.session.token);

    for (const summary of list)
      expect(Object.keys(summary).sort()).toEqual(
        ['createdAt', 'current', 'expiresAt', 'handle', 'ip', 'lastActiveAt', 'userAgent'].sort(),
      );

    expect(list.map((s) => s.handle).sort()).toEqual(
      stored.map((s) => t.auth.sessions.handle(s.id)).sort(),
    );
  });

  it('answers a revoke with no store key, takes no store key as a handle, and audits none', async () => {
    const t = setup();
    const { session } = await t.signedInUser();
    const userId = session.userId;

    // The store key itself is not a handle: it ends nothing.
    expect(
      await t.auth.admin.sessions.revoke({ userId, handle: session.id, actor: ACTOR }),
    ).toEqual({ revoked: false });

    const [listed] = await t.auth.admin.sessions.list({ userId, actor: ACTOR });

    const answer = await t.auth.admin.sessions.revoke({
      userId,
      handle: listed?.handle ?? '',
      actor: ACTOR,
    });

    expect(answer).toEqual({ revoked: true });
    expect(JSON.stringify(answer)).not.toContain(session.id);
    expect(JSON.stringify(t.audit.events)).not.toContain(session.id);
  });
});
