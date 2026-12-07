/* eslint-disable @typescript-eslint/no-unsafe-assignment -- asymmetric matchers are typed any */
// Behaviour pins for plugins/oauth/linking.ts that the flow tests leave loose:
// the audit rows of each step (type, user, reason and data), the context each
// frozen view is taken for, which hooks run how often, and the mail an
// auto-link sends.
import { afterEach, describe, expect, it, vi } from 'vitest';

import { AuthCore } from '../../src/core/auth-core';
import { Throttle } from '../../src/throttle/throttle';
import { ISSUER } from './fixture-idp';
import { oauthApp, type OAuthApp } from './setup';

/** The audit rows without their meta. */
function rows(app: OAuthApp, ...types: string[]) {
  return app.audit.events
    .filter((e) => types.length === 0 || types.includes(e.type))
    .map(({ meta: _meta, ...event }) => event);
}

function seed(provider: string, subject: string, userId: string) {
  return {
    provider,
    subject,
    userId,
    issuer: ISSUER,
    createdAt: 0,
    accessToken: null,
    refreshToken: null,
    accessTokenExpiresAt: null,
  };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('the audit rows of an oauth sign-up and sign-in', () => {
  it('writes the register, link and login rows with the user and the provider', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'new@example.com', emailVerified: true });

    const result = await app.signIn('s');

    if (!result.ok || result.value.kind !== 'session') throw new Error('no session');

    const userId = result.value.session.session.userId;
    const data = { provider: 'acme' };

    expect(rows(app, 'register.created', 'oauth.linked', 'login.success')).toEqual([
      { type: 'register.created', userId, data },
      { type: 'oauth.linked', userId, data },
      { type: 'login.success', userId, data },
    ]);

    app.audit.events.length = 0;
    expect(await app.signIn('s')).toMatchObject({ ok: true });
    expect(rows(app, 'login.success')).toEqual([{ type: 'login.success', userId, data }]);
  });

  it('hands the afterRegister hooks the user and the request meta, and a mark that failed leaves it unverified', async () => {
    const afterRegister = vi.fn();
    const error = vi.fn();

    const app = await oauthApp({
      config: { hooks: { afterRegister }, logger: { warn: () => undefined, error } },
    });

    app.idp.user('a', { email: 'a@example.com', emailVerified: true });
    app.idp.user('b', { email: 'b@example.com', emailVerified: true });

    await app.signIn('a');

    expect(afterRegister).toHaveBeenCalledWith({
      user: expect.objectContaining({ email: 'a@example.com', emailVerified: true }),
      meta: expect.objectContaining({ ip: '203.0.113.7' }),
    });

    vi.spyOn(app.stores.users, 'markEmailVerified').mockRejectedValueOnce(new Error('db down'));
    await app.signIn('b');

    expect(afterRegister).toHaveBeenLastCalledWith({
      user: expect.objectContaining({ email: 'b@example.com', emailVerified: false }),
      meta: expect.anything(),
    });

    expect(error).toHaveBeenCalledWith(expect.stringContaining('verified failed'), {
      userId: expect.any(String),
      error: 'db down',
    });
  });

  it('names every method of a challenge in its row', async () => {
    const app = await oauthApp({
      config: {
        hooks: { loginChallenge: () => ({ challenge: 'c1', methods: ['totp', 'recovery-code'] }) },
      },
    });

    app.idp.user('s', { email: 'n@example.com', emailVerified: true });

    const result = await app.signIn('s');

    expect(result).toMatchObject({ ok: true, value: { kind: 'challenge' } });

    const [row] = rows(app, 'login.challenge');
    const [created] = rows(app, 'register.created');

    expect(row).toEqual({
      type: 'login.challenge',
      userId: created?.userId,
      data: { methods: 'totp,recovery-code', provider: 'acme' },
    });
  });

  it('runs the refusing hooks once before the challenge only when a challenge may follow', async () => {
    const seen: boolean[] = [];

    const plain = await oauthApp({
      config: {
        hooks: { beforeSessionCreate: ({ beforeChallenge }) => void seen.push(!!beforeChallenge) },
      },
    });

    plain.idp.user('s', { email: 'n@example.com', emailVerified: true });

    await plain.signIn('s');
    expect(seen).toEqual([false]);

    seen.length = 0;
    await plain.signIn('s');
    expect(seen).toEqual([false]);

    const asked: boolean[] = [];

    const challenged = await oauthApp({
      config: {
        hooks: {
          loginChallenge: () => null,
          beforeSessionCreate: ({ beforeChallenge }) => void asked.push(!!beforeChallenge),
        },
      },
    });

    challenged.idp.user('s', { email: 'n@example.com', emailVerified: true });
    await challenged.signIn('s');

    asked.length = 0;
    await challenged.signIn('s');
    expect(asked).toEqual([true, false]);
  });

  it('writes one refusal row for a locked account, and keeps no tokens without a cipher', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'n@example.com', emailVerified: true });
    await app.signIn('s');

    const setTokens = vi.spyOn(app.store, 'setTokens');

    app.audit.events.length = 0;

    const locked = vi.spyOn(Throttle.prototype, 'isPermanentlyLocked').mockResolvedValue(true);

    try {
      expect(await app.signIn('s')).toMatchObject({ ok: false, code: 'account_locked' });
    } finally {
      locked.mockRestore();
    }

    expect(rows(app, 'oauth.failed')).toEqual([
      {
        type: 'oauth.failed',
        userId: expect.any(String),
        reason: 'permanently_locked',
      },
    ]);

    await app.signIn('s');
    expect(setTokens).not.toHaveBeenCalled();
  });

  it('refuses a sign-in whose link was taken back after the epoch read', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'n@example.com', emailVerified: true });
    await app.signIn('s');

    const find = app.store.find.bind(app.store);

    vi.spyOn(app.store, 'find').mockImplementationOnce(find).mockResolvedValueOnce(null);

    app.audit.events.length = 0;

    expect(await app.signIn('s')).toMatchObject({
      ok: false,
      code: 'oauth_failed',
      reason: 'link_removed',
    });

    expect(rows(app, 'oauth.failed')).toEqual([
      { type: 'oauth.failed', userId: expect.any(String), reason: 'link_removed' },
    ]);
  });
});

describe('the frozen view contexts', () => {
  it('names the step each view was taken for', async () => {
    const app = await oauthApp();
    const spy = vi.spyOn(AuthCore.prototype, 'readOnlyUser');

    app.idp.user('s', { email: 'new@example.com', emailVerified: true });
    await app.signIn('s');

    expect(spy.mock.calls.map((c) => c[1])).toEqual([
      'oauth:sign-up',
      'oauth:sign-up',
      'issue:oauth',
    ]);

    spy.mockClear();
    await app.signIn('s');
    expect(spy.mock.calls.map((c) => c[1])).toEqual(['oauth:login', 'issue:oauth']);

    await app.passwordUser('ada@example.com');
    const bob = await app.passwordUser('bob@example.com');

    app.idp.user('t', { email: 'ada@example.com', emailVerified: true });
    spy.mockClear();
    await app.signIn('t');
    expect(spy.mock.calls.map((c) => c[1])).toContain('oauth:auto-link');

    app.idp.user('u', { email: 'x@example.com', emailVerified: false });
    spy.mockClear();
    await app.link(bob.session, 'u');
    expect(spy.mock.calls.map((c) => c[1])).toContain('oauth:link');
  });
});

describe('the audit rows of an auto-link', () => {
  it('mails the owner of an account that had a way in, and not an empty one', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');

    app.idp.user('s', { email: 'ada@example.com', emailVerified: true });

    const result = await app.signIn('s');

    expect(result).toMatchObject({ ok: true, value: { kind: 'session', created: false } });

    const mails = app.mailer.sent.filter((m) => m.type === 'provider-linked');

    expect(mails).toHaveLength(1);
    expect(mails[0]).toMatchObject({ to: 'ada@example.com', userId: ada.userId, provider: 'acme' });

    // A passwordless account with no link yet: nobody earlier to warn.
    const empty = await oauthApp();

    empty.idp.user('a', { email: 'p@example.com', emailVerified: true });

    const first = await empty.signIn('a');

    if (!first.ok || first.value.kind !== 'session') throw new Error('no session');

    await empty.store.unlinkAll(first.value.session.session.userId);
    empty.idp.user('b', { email: 'p@example.com', emailVerified: true });
    expect(await empty.signIn('b')).toMatchObject({ ok: true });
    expect(empty.mailer.sent.filter((m) => m.type === 'provider-linked')).toHaveLength(0);

    // A passwordless account that already had another provider linked: mailed,
    // and a link of another provider does not count as this provider's.
    const other = await oauthApp();

    other.idp.user('a', { email: 'q@example.com', emailVerified: true });

    const made = await other.signIn('a');

    if (!made.ok || made.value.kind !== 'session') throw new Error('no session');

    const id = made.value.session.session.userId;

    await other.store.unlinkAll(id);
    await other.store.link(seed('github', 'g', id));
    other.idp.user('b', { email: 'q@example.com', emailVerified: true });

    expect(await other.signIn('b')).toMatchObject({ ok: true, value: { kind: 'session' } });
    expect(other.mailer.sent.filter((m) => m.type === 'provider-linked')).toHaveLength(1);
  });

  it('hands a second-factor hook the user, and logs the one that threw with its user and message', async () => {
    const hook = vi.fn(() => false);
    const error = vi.fn();

    const app = await oauthApp({
      config: {
        hooks: { secondFactorActive: [hook, () => Promise.reject(new Error('down'))] as never },
        logger: { warn: () => undefined, error },
      },
    });

    const ada = await app.passwordUser('ada@example.com');

    app.idp.user('s', { email: 'ada@example.com', emailVerified: true });
    await app.signIn('s');

    expect(hook).toHaveBeenCalledWith({
      user: expect.objectContaining({ id: ada.userId, email: 'ada@example.com' }),
    });

    expect(error).toHaveBeenCalledWith(expect.stringContaining('secondFactorActive hook threw'), {
      userId: ada.userId,
      error: 'down',
    });
  });

  it('files each linking refusal under oauth.link_refused with its reason and user', async () => {
    const app = await oauthApp();
    const ada = await app.passwordUser('ada@example.com');

    app.idp.user('s', { email: 'ada@example.com', emailVerified: true });
    vi.spyOn(app.store, 'link').mockResolvedValueOnce(false);

    expect(await app.signIn('s')).toMatchObject({
      ok: false,
      code: 'oauth_account_in_use',
      reason: 'link_conflict',
    });

    expect(rows(app, 'oauth.link_refused')).toEqual([
      { type: 'oauth.link_refused', userId: ada.userId, reason: 'link_conflict' },
    ]);

    // A new address that loses the race for the subject.
    const fresh = await oauthApp();

    fresh.idp.user('n', { email: 'n@example.com', emailVerified: true });
    vi.spyOn(fresh.store, 'link').mockResolvedValueOnce(false);

    expect(await fresh.signIn('n')).toMatchObject({
      ok: false,
      code: 'oauth_account_in_use',
      reason: 'link_conflict',
    });

    expect(rows(fresh, 'oauth.link_refused')).toEqual([
      { type: 'oauth.link_refused', userId: expect.any(String), reason: 'link_conflict' },
    ]);
  });

  it('files a held address and a lost address race under oauth.link_refused', async () => {
    const app = await oauthApp();

    app.idp.user('s', { email: 'race@example.com', emailVerified: true });
    vi.spyOn(app.stores.users, 'create').mockResolvedValueOnce(null);

    expect(await app.signIn('s')).toMatchObject({
      ok: false,
      code: 'oauth_link_required',
      reason: 'email_in_use',
    });

    expect(rows(app, 'oauth.link_refused')).toEqual([
      { type: 'oauth.link_refused', reason: 'email_in_use' },
    ]);

    const held = await oauthApp();

    held.idp.user('s', { email: 'held@example.com', emailVerified: true });
    vi.spyOn(AuthCore.prototype, 'isAddressHeld').mockResolvedValueOnce(true);

    expect(await held.signIn('s')).toMatchObject({
      ok: false,
      code: 'oauth_link_required',
      reason: 'address_held',
    });

    expect(rows(held, 'oauth.link_refused')).toEqual([
      { type: 'oauth.link_refused', reason: 'address_held' },
    ]);
  });
});
