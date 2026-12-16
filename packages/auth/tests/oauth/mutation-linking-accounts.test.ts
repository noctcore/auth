/* eslint-disable @typescript-eslint/no-unsafe-assignment -- asymmetric matchers are typed any */
// Behaviour pins for plugins/oauth/linking.ts, part two: linking from a
// session, taking a link back, unlinking, the sealed provider tokens and the
// securing step.
import { afterEach, describe, expect, it, vi } from 'vitest';

import { LINK_RACED_REVOCATION, dropLinks } from '../../src/plugins/oauth/linking';
import type { Runtime } from '../../src/plugins/oauth/runtime';
import type { SecretCipher } from '../../src/ports/two-factor';
import { testCipher } from '../two-factor/setup';
import { meta, oauthApp, type OAuthApp } from './setup';

/** The audit rows without their meta. */
function rows(app: OAuthApp, ...types: string[]) {
  return app.audit.events
    .filter((e) => types.includes(e.type))
    .map(({ meta: _meta, ...event }) => event);
}

async function startLink(
  app: OAuthApp,
  session: Awaited<ReturnType<OAuthApp['passwordUser']>>['session'],
) {
  const started = await app.auth.oauth.authorizeLink({ session, provider: 'acme', meta: meta() });

  if (!started.ok) throw new Error(started.reason);

  return started.value;
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('a link taken back', () => {
  it('names the user, the provider and the reason in its rows, and ends every session', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');
    const link = app.store.link.bind(app.store);

    vi.spyOn(app.store, 'link').mockImplementationOnce(async (account) => {
      const written = await link(account);

      await app.auth.sessions.revokeAll({ session: ada.session, meta: meta() });

      return written;
    });

    app.idp.user('s', { email: 'ada@example.com', emailVerified: true });
    app.audit.events.length = 0;

    expect(await app.signIn('s')).toMatchObject({
      ok: false,
      code: 'session_expired',
      reason: 'link_raced',
    });

    const id = ada.userId;

    expect(rows(app, 'oauth.unlinked')).toEqual([
      { type: 'oauth.unlinked', userId: id, reason: 'revoke-all', data: { provider: 'acme' } },
      { type: 'oauth.unlinked', userId: id, reason: 'link_raced', data: { provider: 'acme' } },
    ]);

    expect(rows(app, 'oauth.link_refused')).toEqual([
      { type: 'oauth.link_refused', userId: id, reason: 'link_raced' },
    ]);

    expect(LINK_RACED_REVOCATION).toBe('oauth-link-raced');
    expect(rows(app, 'sessions.revoked').map((row) => row.reason)).toContain('oauth-link-raced');
  });
});

describe('a link from a session', () => {
  it('files its refusals under oauth.link_refused with their reasons', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');
    const bob = await app.passwordUser('bob@example.com');

    const first = await startLink(app, ada.session);

    expect(
      await app.finish(app.idp.approve(first.url, 's'), app.cookieHeader(first), {
        session: bob.session,
      }),
    ).toMatchObject({ code: 'session_expired', reason: 'link_session_mismatch' });

    expect(rows(app, 'oauth.link_refused')).toEqual([
      { type: 'oauth.link_refused', userId: ada.userId, reason: 'link_session_mismatch' },
    ]);

    // Same user, another session id.
    const third = await startLink(app, ada.session);

    expect(
      await app.finish(app.idp.approve(third.url, 's'), app.cookieHeader(third), {
        session: { ...ada.session, id: 'another-session' },
      }),
    ).toMatchObject({ code: 'session_expired', reason: 'link_session_mismatch' });

    app.audit.events.length = 0;

    const second = await startLink(app, ada.session);

    vi.spyOn(app.stores.users, 'findById').mockResolvedValueOnce({
      id: ada.userId,
      email: ada.email,
      emailVerified: false,
    });

    expect(
      await app.finish(app.idp.approve(second.url, 's'), app.cookieHeader(second), {
        session: ada.session,
      }),
    ).toMatchObject({ code: 'email_unverified', reason: 'email_not_verified' });

    expect(rows(app, 'oauth.link_refused')).toEqual([
      { type: 'oauth.link_refused', userId: ada.userId, reason: 'email_not_verified' },
    ]);

    app.audit.events.length = 0;
    expect(await app.link(ada.session, 'held')).toMatchObject({ ok: true });

    expect(rows(app, 'oauth.linked')).toEqual([
      { type: 'oauth.linked', userId: ada.userId, data: { provider: 'acme' } },
    ]);

    app.audit.events.length = 0;

    expect(await app.link(bob.session, 'held')).toMatchObject({
      code: 'oauth_account_in_use',
      reason: 'subject_linked_elsewhere',
    });

    expect(rows(app, 'oauth.link_refused')).toEqual([
      { type: 'oauth.link_refused', userId: bob.userId, reason: 'subject_linked_elsewhere' },
    ]);

    app.audit.events.length = 0;
    vi.spyOn(app.store, 'link').mockResolvedValueOnce(false);

    expect(await app.link(bob.session, 'fresh')).toMatchObject({
      code: 'oauth_account_in_use',
      reason: 'link_conflict',
    });

    expect(rows(app, 'oauth.link_refused')).toEqual([
      { type: 'oauth.link_refused', userId: bob.userId, reason: 'link_conflict' },
    ]);
  });
});

describe('unlinking and listing', () => {
  it('answers each refusal with its reason, and writes one row for a removal', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');
    const input = { session: ada.session, provider: 'acme', meta: meta() };

    vi.spyOn(app.stores.users, 'findCredentialById').mockResolvedValueOnce(null);

    expect(await app.auth.oauth.unlink(input)).toMatchObject({
      code: 'session_expired',
      reason: 'user_missing',
    });

    expect(rows(app, 'oauth.failed')).toEqual([
      { type: 'oauth.failed', userId: ada.userId, reason: 'user_missing' },
    ]);

    await app.link(ada.session, 's');
    app.audit.events.length = 0;

    expect(await app.auth.oauth.unlink(input)).toEqual({ ok: true, value: undefined });

    expect(rows(app, 'oauth.unlinked')).toEqual([
      { type: 'oauth.unlinked', userId: ada.userId, data: { provider: 'acme' } },
    ]);

    // A passwordless account keeps its last method.
    const only = await oauthApp();

    only.idp.user('o', { email: 'o@example.com', emailVerified: true });

    const made = await only.signIn('o');

    if (!made.ok || made.value.kind !== 'session') throw new Error('no session');

    const session = made.value.session.session;

    expect(await only.auth.oauth.unlink({ session, provider: 'acme', meta: meta() })).toMatchObject(
      {
        code: 'last_sign_in_method',
        reason: 'only_sign_in_method',
      },
    );

    await only.auth.logout({ token: made.value.session.token, meta: meta() });
    only.audit.events.length = 0;

    expect(await only.auth.oauth.accounts(session)).toMatchObject({
      code: 'session_expired',
      reason: 'session_not_live',
    });

    expect(rows(only, 'oauth.failed')).toEqual([
      { type: 'oauth.failed', userId: session.userId, reason: 'session_not_live' },
    ]);
  });
});

/** A cipher over the test one whose opened plaintext `tamper` may rewrite or replace. */
function tampering() {
  const inner = testCipher();
  const seen: Array<{ context: unknown; plaintext: Record<string, unknown> }> = [];

  const state: {
    tamper?: (plain: Record<string, unknown>) => Uint8Array | Record<string, unknown>;
  } = {};

  const cipher: SecretCipher = {
    async encrypt(secret, context) {
      seen.push({
        context,
        plaintext: JSON.parse(new TextDecoder().decode(secret)) as Record<string, unknown>,
      });

      return inner.cipher.encrypt(secret, context);
    },
    async decrypt(ciphertext, context) {
      const opened = await inner.cipher.decrypt(ciphertext, context);

      if (!state.tamper) return opened;

      const plain = JSON.parse(new TextDecoder().decode(opened)) as Record<string, unknown>;
      const changed = state.tamper(plain);

      return changed instanceof Uint8Array
        ? changed
        : new TextEncoder().encode(JSON.stringify(changed));
    },
  };

  return { cipher, state, seen, calls: inner.calls };
}

describe('sealed provider tokens', () => {
  async function sealedApp() {
    const t = tampering();
    const error = vi.fn();

    const app = await oauthApp({
      plugin: { tokens: { cipher: t.cipher } },
      config: { logger: { warn: () => undefined, error } },
    });

    const ada = await app.passwordUser('ada@example.com');

    app.idp.user('s', { email: 'x@example.com', emailVerified: true });
    await app.link(ada.session, 's');

    const read = () => app.auth.oauth.providerTokens({ session: ada.session, provider: 'acme' });

    return { app, t, ada, read, error };
  }

  it('seals the purpose, provider, subject and field into the plaintext and the cipher context', async () => {
    const { t, ada } = await sealedApp();

    const access = t.seen.find((s) => s.plaintext['field'] === 'access');
    const refresh = t.seen.find((s) => s.plaintext['field'] === 'refresh');

    expect(access).toEqual({
      context: {
        userId: ada.userId,
        provider: 'acme',
        subject: 's',
        purpose: 'oauth-token',
        field: 'access',
      },
      plaintext: {
        v: 1,
        purpose: 'oauth-token',
        provider: 'acme',
        subject: 's',
        field: 'access',
        token: 'access-s',
      },
    });

    expect(refresh?.context).toMatchObject({ purpose: 'oauth-token', field: 'refresh' });
  });

  it('opens a sealed token only when every field of the plaintext matches', async () => {
    const { t, read, error } = await sealedApp();

    expect(await read()).toMatchObject({ ok: true, value: { accessToken: 'access-s' } });

    const bad: Array<(p: Record<string, unknown>) => Record<string, unknown> | Uint8Array> = [
      (p) => ({ ...p, v: 2 }),
      (p) => ({ ...p, purpose: 'other' }),
      (p) => ({ ...p, provider: 'other' }),
      (p) => ({ ...p, subject: 'other' }),
      (p) => ({ ...p, field: p['field'] === 'access' ? 'refresh' : 'access' }),
      (p) => ({ ...p, token: 5 }),
      () => new TextEncoder().encode('null'),
      () => new TextEncoder().encode('"text"'),
      () => new TextEncoder().encode('not json'),
    ];

    for (const tamper of bad) {
      t.state.tamper = tamper;
      error.mockClear();

      expect(await read()).toMatchObject({
        ok: false,
        code: 'oauth_failed',
        reason: 'token_unreadable',
      });

      expect(error).toHaveBeenCalledWith(
        expect.stringContaining('stored provider token did not open'),
        {
          provider: 'acme',
          userId: expect.any(String),
        },
      );
    }
  });

  it('refuses a plaintext that is not valid UTF-8', async () => {
    const { t, read } = await sealedApp();

    t.state.tamper = (plain) => {
      const bytes = new TextEncoder().encode(JSON.stringify({ ...plain, token: 'ZZ' }));
      const at = bytes.findIndex((b, i) => b === 0x5a && bytes[i + 1] === 0x5a);

      bytes[at] = 0xff;

      return bytes;
    };

    expect(await read()).toMatchObject({ ok: false, reason: 'token_unreadable' });
  });

  it('opens only the access token when no refresh token is kept', async () => {
    const { app, t, read } = await sealedApp();

    await app.store.setTokens('acme', 's', {
      accessToken: (await app.store.find('acme', 's'))?.accessToken ?? null,
      refreshToken: null,
      accessTokenExpiresAt: null,
    });

    const before = t.calls.decrypt;

    expect(await read()).toMatchObject({ ok: true, value: { refreshToken: null } });
    expect(t.calls.decrypt - before).toBe(1);
  });
});

describe('securing an account', () => {
  function fake(credential: { passwordHash: string | null } | null, providers: string[]) {
    const emitted: unknown[] = [];

    const runtime = {
      core: {
        users: { findCredentialById: vi.fn(async () => credential) },
        emit: vi.fn(async (event: unknown) => void emitted.push(event)),
      },
      store: { unlinkAll: vi.fn(async () => providers) },
    } as unknown as Runtime;

    return { runtime, emitted, runtimeStore: runtime.store };
  }

  it('drops every link on a recovery, password or not', async () => {
    for (const reason of ['password-reset', 'email-reverted'] as const) {
      const { runtime, emitted } = fake({ passwordHash: null }, ['acme', 'github']);

      await dropLinks(runtime, 'u1', reason);

      expect(emitted).toEqual([
        { type: 'oauth.unlinked', userId: 'u1', reason, data: { provider: 'acme' } },
        { type: 'oauth.unlinked', userId: 'u1', reason, data: { provider: 'github' } },
      ]);
    }
  });

  it('drops the links of an account with a password on a password change or sign-out everywhere', async () => {
    for (const reason of ['password-change', 'revoke-all'] as const) {
      const { runtime, emitted } = fake({ passwordHash: 'hash' }, ['acme']);

      await dropLinks(runtime, 'u1', reason);

      expect(emitted).toEqual([
        { type: 'oauth.unlinked', userId: 'u1', reason, data: { provider: 'acme' } },
      ]);
    }
  });

  it('keeps the links of a passwordless or missing account on a password change or sign-out everywhere', async () => {
    for (const reason of ['password-change', 'revoke-all'] as const) {
      for (const credential of [{ passwordHash: null }, { passwordHash: '' }, null]) {
        const { runtime, emitted } = fake(credential, ['acme']);

        await dropLinks(runtime, 'u1', reason);

        expect(emitted).toEqual([]);
        expect((runtime.store.unlinkAll as ReturnType<typeof vi.fn>).mock.calls).toEqual([]);
      }
    }
  });
});
