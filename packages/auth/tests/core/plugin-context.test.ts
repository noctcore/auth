import { describe, expect, it } from 'vitest';

import { hmacSha256Hex } from '../../src/crypto/hash';
import { setup } from '../flows/setup';

describe('plugin context', () => {
  it('derives a keyed hash per purpose from the server secret, never the secret itself', () => {
    const { auth } = setup();
    const { context } = auth;
    const a = context.keyedHash('purpose-a', 'message');

    expect(a).toMatch(/^[0-9a-f]{64}$/u);
    expect(context.keyedHash('purpose-a', 'message')).toBe(a);
    expect(context.keyedHash('purpose-b', 'message')).not.toBe(a);
    expect(context.keyedHash('purpose-a', 'other')).not.toBe(a);

    expect(a).not.toBe(
      hmacSha256Hex(
        new TextEncoder().encode('test-secret-that-is-at-least-32-bytes-long'),
        'message',
      ),
    );

    expect(
      setup({ secret: 'another-secret-that-is-at-least-32-bytes' }).auth.context.keyedHash(
        'purpose-a',
        'message',
      ),
    ).not.toBe(a);
  });

  it('checks fresh authentication against session.freshAuthAge', async () => {
    const t = setup({ session: { freshAuthAge: '5m' } });
    const { session } = await t.signedInUser();

    expect(t.auth.context.requireFreshAuth(session)).toEqual({ ok: true, value: undefined });
    t.clock.advance(5 * 60_000);
    expect(t.auth.context.requireFreshAuth(session)).toEqual({ ok: true, value: undefined });
    t.clock.advance(1);

    expect(t.auth.context.requireFreshAuth(session)).toEqual({
      ok: false,
      code: 'fresh_auth_required',
      reason: 'stale_authentication',
    });
  });

  describe('requireActingSession', () => {
    const notActive = { ok: false, code: 'session_expired', reason: 'session_not_active' };
    const disabled = { ok: false, code: 'session_expired', reason: 'disabled_account' };

    it('answers the live copy of a live session of an open account', async () => {
      const t = setup();
      const { session } = await t.signedInUser();
      const handBuilt = { ...session, authenticatedAt: t.clock.now() + 60_000 };
      const acting = await t.auth.context.requireActingSession(handBuilt);

      expect(acting).toEqual({ ok: true, value: session });
    });

    it('refuses a revoked session, one of another user and a value that is no session', async () => {
      const t = setup();
      const { session } = await t.signedInUser();
      const other = await t.signedInUser('grace@example.com');
      const { context } = t.auth;

      expect(
        await context.requireActingSession({ ...session, userId: other.session.userId }),
      ).toEqual(notActive);

      for (const value of [null, undefined, 'token', { id: 1 }])
        expect(await context.requireActingSession(value as unknown as typeof session)).toEqual(
          notActive,
        );

      await t.stores.sessions.delete(session.userId, [session.id]);

      expect(await context.requireActingSession(session)).toEqual(notActive);
    });

    it('refuses a live session of a disabled account, before freshness', async () => {
      const t = setup({ session: { freshAuthAge: '5m' } });
      const { session } = await t.signedInUser();

      await t.stores.users.disableAccount(session.userId, {
        disabledAt: t.clock.now(),
        reason: 'banned',
        actor: null,
      });

      expect(await t.auth.context.requireActingSession(session)).toEqual(disabled);

      t.clock.advance(5 * 60_000 + 1);

      expect(await t.auth.context.requireActingSession(session, { fresh: true })).toEqual(disabled);
    });

    it('with fresh, refuses a stale session as requireFreshAuth does', async () => {
      const t = setup({ session: { freshAuthAge: '5m' } });
      const { session } = await t.signedInUser();

      t.clock.advance(5 * 60_000 + 1);

      expect((await t.auth.context.requireActingSession(session)).ok).toBe(true);

      expect(await t.auth.context.requireActingSession(session, { fresh: true })).toEqual({
        ok: false,
        code: 'fresh_auth_required',
        reason: 'stale_authentication',
      });
    });
  });

  it('hands plugins the session cookie config', () => {
    const { auth } = setup({ session: { cookie: { name: 'sid', secure: false } } });

    expect(auth.context.cookie).toEqual({ name: 'sid', secure: false });
  });
});
