// The module in a real Nest app: signing in and out, the closed default, the
// CSRF layer, expired and revoked sessions, rotation, roles and fresh auth.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Browser, boot, EMAIL, PASSWORD, type Booted } from './support';

let t: Booted;

afterEach(async () => {
  await t.app.close();
});

describe('signing in and reading the session', () => {
  it('hands out a pre-session and a CSRF cookie on the first visit, then signs in', async () => {
    t = await boot();
    const browser = new Browser(t.app);
    const visit = await browser.send('GET', '/api/health');

    expect(visit.status).toBe(200);
    expect(browser.cookies.has('presession')).toBe(true);
    expect(browser.cookies.has('csrf')).toBe(true);

    const login = await browser.send('POST', '/api/login', { email: EMAIL, password: PASSWORD });

    expect(login.status).toBe(201);
    expect(login.body['csrfToken']).toBe(browser.csrf);
    expect(browser.cookies.has('session')).toBe(true);
    expect(browser.cookies.has('device')).toBe(true);

    const me = await browser.send('GET', '/api/me');

    expect(me).toMatchObject({
      status: 200,
      body: { user: t.userId, email: EMAIL, session: true },
    });
  });

  it('keeps the CSRF cookie it already handed out while the binding is the same', async () => {
    t = await boot();
    const browser = new Browser(t.app);

    await browser.signIn();
    const again = await browser.send('GET', '/api/me');

    expect(again.setCookies).toEqual([]);
  });

  it('works the same when the options come from forRootAsync', async () => {
    t = await boot({ async: true });
    const browser = new Browser(t.app);

    expect((await browser.signIn()).status).toBe(201);
    expect((await browser.send('GET', '/api/me')).status).toBe(200);
  });

  it('gives a public route the user when there is one, and null when there is not', async () => {
    t = await boot();
    const browser = new Browser(t.app);

    expect((await browser.send('GET', '/api/whoami')).body).toEqual({ user: null });

    await browser.signIn();

    expect((await browser.send('GET', '/api/whoami')).body).toEqual({ user: t.userId });
  });

  it('builds RequestMeta from the trusted hops, the user agent and the origin', async () => {
    t = await boot();
    const browser = new Browser(t.app, '192.0.2.44');

    await browser.signIn();
    const meta = await browser.send('GET', '/api/meta', undefined, { 'user-agent': 'TestBrowser' });

    expect(meta.body).toEqual({
      ip: '192.0.2.44',
      userAgent: 'TestBrowser',
      origin: 'http://app.test',
    });

    const bare = await browser.send('GET', '/api/meta', undefined, {
      origin: null,
      'user-agent': null,
    });

    expect(bare.body).toEqual({ ip: '192.0.2.44', userAgent: '' });
  });
});

describe('unauthenticated access', () => {
  it('refuses a protected route without a session, with a fixed body', async () => {
    t = await boot();
    const answer = await new Browser(t.app).send('GET', '/api/me');

    expect(answer).toMatchObject({ status: 401, body: { error: { code: 'session_expired' } } });
  });

  it('refuses a made-up session cookie and clears it', async () => {
    t = await boot();
    const browser = new Browser(t.app);

    browser.cookies.set('session', 'not-a-real-token');
    const answer = await browser.send('GET', '/api/me');

    expect(answer.status).toBe(401);

    expect(
      answer.setCookies.some((c) => c.startsWith('session=;') && c.includes('Max-Age=0')),
    ).toBe(true);

    expect(browser.cookies.has('session')).toBe(false);
  });

  it('lets public routes and whole public controllers through', async () => {
    t = await boot();
    const browser = new Browser(t.app);

    expect((await browser.send('GET', '/api/health')).status).toBe(200);
    expect((await browser.send('GET', '/open')).status).toBe(200);
  });
});

describe('expired and revoked sessions', () => {
  it('refuses a session past its idle timeout', async () => {
    t = await boot();
    const browser = new Browser(t.app);

    await browser.signIn();
    t.clock.advance(25 * 60 * 60 * 1000);

    expect((await browser.send('GET', '/api/me')).status).toBe(401);
  });

  it('refuses a session revoked by signing out everywhere', async () => {
    t = await boot();
    const browser = new Browser(t.app);

    await browser.signIn();
    const stolen = new Map(browser.cookies);

    await t.auth.context.revokeAllSessions(t.userId, 'revoke-all');
    const thief = new Browser(t.app);

    for (const [name, value] of stolen) thief.cookies.set(name, value);

    expect((await thief.send('GET', '/api/me')).status).toBe(401);
  });

  it('signs out a session whose user no longer exists', async () => {
    t = await boot();
    const browser = new Browser(t.app);

    await browser.signIn();
    const users = t.auth.context.users as { findById: (id: string) => Promise<unknown> };

    users.findById = async () => null;

    expect((await browser.send('GET', '/api/me')).status).toBe(401);
  });

  it('signs out: clears the session cookie and starts a new pre-session', async () => {
    t = await boot();
    const browser = new Browser(t.app);

    await browser.signIn();
    const token = browser.cookies.get('session') ?? '';
    const out = await browser.send('POST', '/api/logout');

    expect(out.status).toBe(201);
    expect(out.body['csrfToken']).toBe(browser.csrf);
    expect(browser.cookies.has('session')).toBe(false);
    expect(browser.cookies.has('presession')).toBe(true);
    expect((await t.auth.validateRequest({ token })).ok).toBe(false);
    expect((await browser.send('GET', '/api/me')).status).toBe(401);
  });

  it('signs out when the store cannot delete the session: the core fences it', async () => {
    t = await boot();
    const browser = new Browser(t.app);

    await browser.signIn();
    const token = browser.cookies.get('session') ?? '';
    const failing = vi.spyOn(t.stores.sessions, 'delete').mockRejectedValue(new Error('down'));
    const out = await browser.send('POST', '/api/logout');

    expect(out.status).toBe(201);
    expect(browser.cookies.has('session')).toBe(false);
    expect((await t.auth.validateRequest({ token })).ok).toBe(false);

    failing.mockRestore();
    expect((await t.auth.validateRequest({ token })).ok).toBe(false);
  });

  it('clears the session and CSRF cookies even when the sign-out fails, then answers the error', async () => {
    t = await boot();
    const browser = new Browser(t.app);

    await browser.signIn();
    const token = browser.cookies.get('session') ?? '';
    const csrf = browser.csrf;

    vi.spyOn(t.stores.sessions, 'delete').mockRejectedValue(new Error('down'));
    vi.spyOn(t.stores.sessions, 'bumpEpoch').mockRejectedValue(new Error('down'));

    const out = await browser.send('POST', '/api/logout');

    expect(out.status).toBe(500);
    expect(browser.cookies.has('session')).toBe(false);
    expect(browser.cookies.has('presession')).toBe(true);
    expect(browser.csrf).not.toBe(csrf);
    expect(browser.csrf).not.toBe('');
    // Documented: with the fence failed too, the session itself stays valid.
    expect((await t.auth.validateRequest({ token })).ok).toBe(true);
  });
});

describe('rotation', () => {
  it('sets the new session cookie and a CSRF token bound to it, and the old token stops working', async () => {
    t = await boot();
    const browser = new Browser(t.app);

    await browser.signIn();
    const oldSession = browser.cookies.get('session') ?? '';
    const oldCsrf = browser.csrf;
    const rotated = await browser.send('POST', '/api/reauthenticate', { password: PASSWORD });

    expect(rotated.status).toBe(201);
    expect(browser.cookies.get('session')).not.toBe(oldSession);
    expect(browser.csrf).not.toBe(oldCsrf);
    expect(rotated.body['csrfToken']).toBe(browser.csrf);
    expect((await t.auth.validateRequest({ token: oldSession })).ok).toBe(false);

    expect((await browser.send('POST', '/api/echo', { a: 1 })).status).toBe(201);

    const stale = await browser.send('POST', '/api/echo', { a: 1 }, { 'x-csrf-token': oldCsrf });

    expect(stale.status).toBe(403);
  });

  it('hands a fresh CSRF cookie to a page whose session changed elsewhere', async () => {
    t = await boot();
    const browser = new Browser(t.app);

    await browser.send('GET', '/api/health');
    const preSessionCsrf = browser.csrf;

    // Sign in without picking up the cookies the login answer set for CSRF.
    const login = await browser.send('POST', '/api/login', { email: EMAIL, password: PASSWORD });

    browser.cookies.set('csrf', preSessionCsrf);
    expect(login.status).toBe(201);

    const next = await browser.send('GET', '/api/me');

    expect(next.setCookies.some((c) => c.startsWith('csrf='))).toBe(true);
    expect(browser.csrf).not.toBe(preSessionCsrf);
  });
});

describe('roles', () => {
  it('lets a user with the role through and refuses one without it', async () => {
    t = await boot();
    const browser = new Browser(t.app);

    await browser.signIn();

    expect((await browser.send('GET', '/api/admin')).status).toBe(403);

    t.roles.set(t.userId, ['admin']);

    expect((await browser.send('GET', '/api/admin')).body).toEqual({ admin: true });
  });

  it('needs the controller role and the handler role both', async () => {
    t = await boot();
    const browser = new Browser(t.app);

    await browser.signIn();
    t.roles.set(t.userId, ['staff']);

    expect((await browser.send('GET', '/staff')).status).toBe(200);
    expect((await browser.send('GET', '/staff/payroll')).status).toBe(403);

    t.roles.set(t.userId, ['admin']);

    expect((await browser.send('GET', '/staff/payroll')).status).toBe(200);
  });

  it('accepts roles from an async function', async () => {
    t = await boot({ options: { roles: async () => ['admin'] } });
    const browser = new Browser(t.app);

    await browser.signIn();

    expect((await browser.send('GET', '/api/admin')).status).toBe(200);
  });
});

describe('fresh authentication', () => {
  it('lets a recent proof through and refuses one older than freshAuthAge', async () => {
    t = await boot();
    const browser = new Browser(t.app);

    await browser.signIn();

    expect((await browser.send('POST', '/api/sensitive')).status).toBe(201);

    t.clock.advance(11 * 60 * 1000);

    expect((await browser.send('POST', '/api/sensitive')).body).toEqual({
      error: { code: 'fresh_auth_required' },
    });

    await browser.send('POST', '/api/reauthenticate', { password: PASSWORD });

    expect((await browser.send('POST', '/api/sensitive')).status).toBe(201);
  });

  it('applies a stricter maxAge on top of freshAuthAge', async () => {
    t = await boot();
    const browser = new Browser(t.app);

    await browser.signIn();

    expect((await browser.send('POST', '/api/very-sensitive')).status).toBe(201);

    t.clock.advance(2 * 60 * 1000);

    expect((await browser.send('POST', '/api/very-sensitive')).status).toBe(403);
    expect((await browser.send('POST', '/api/sensitive')).status).toBe(201);
  });
});

describe('shutting down', () => {
  it('waits for background mail before the app finishes closing', async () => {
    t = await boot();

    let release: () => void = () => undefined;
    let delivered = false;

    t.mailer.send = async () => {
      await new Promise<void>((resolve) => (release = resolve));
      delivered = true;
    };

    await t.auth.requestPasswordReset({ email: EMAIL, meta: { ip: '203.0.113.9' } });

    let closed = false;
    const closing = t.app.close().then(() => (closed = true));

    await new Promise((resolve) => setImmediate(resolve));
    expect(closed).toBe(false);

    release();
    await closing;
    expect(delivered).toBe(true);

    // Already closed: the shared afterEach must not close it again.
    t = { ...t, app: { close: async () => undefined } as never };
  });

  it('closes anyway after shutdownTimeout when a send never settles', async () => {
    t = await boot({ options: { shutdownTimeout: '50ms' } });
    t.mailer.send = () => new Promise<void>(() => undefined);

    await t.auth.requestPasswordReset({ email: EMAIL, meta: { ip: '203.0.113.9' } });

    // No elapsed-time assertion: the limit is this test's own 8 s timeout (the last
    // argument below). With the 50 ms option ignored the close waits for the 10 s
    // default and the test fails; a loaded machine cannot fail a fast close.
    await t.app.close();

    t = { ...t, app: { close: async () => undefined } as never };
  }, 8_000);
});

describe('session handles', () => {
  it('sends no raw evicted session id to the client when the cap evicts', async () => {
    t = await boot({ maxPerUser: 1 });
    const laptop = new Browser(t.app);
    const phone = new Browser(t.app, '198.51.100.8');

    await laptop.signIn();
    const [evicted = ''] = (await t.stores.sessions.listByUser(t.userId)).map((s) => s.id);
    const answer = await phone.signIn();

    expect(evicted).toMatch(/^[0-9a-f]{64}$/u);
    expect(await t.stores.sessions.get(evicted)).toBeNull();
    // Neither the body nor any cookie the sign-in set names the evicted session.
    expect(JSON.stringify([answer.body, answer.setCookies])).not.toContain(evicted);
    expect((await laptop.send('GET', '/api/me')).status).toBe(401);
  });

  it('lists handles, never store keys, and revokes another device by its handle', async () => {
    t = await boot();
    const laptop = new Browser(t.app);
    const phone = new Browser(t.app, '198.51.100.8');

    await laptop.signIn();
    await phone.signIn();

    const keys = (await t.stores.sessions.listByUser(t.userId)).map((s) => s.id);
    const listed = await laptop.send('GET', '/api/sessions');
    const sessions = listed.body['sessions'] as { handle: string; current: boolean }[];

    expect(keys).toHaveLength(2);
    expect(sessions).toHaveLength(2);

    for (const key of keys) expect(JSON.stringify(listed.body)).not.toContain(key);

    const other = sessions.find((s) => !s.current);

    expect(other?.handle).toMatch(/^[\w-]{43}$/u);

    for (const handle of [...keys, 'not-a-handle', 42]) {
      const answer = await laptop.send('POST', '/api/sessions/revoke', { handle });

      expect(answer).toMatchObject({ status: 201, body: { revoked: false } });
    }

    expect((await phone.send('GET', '/api/me')).status).toBe(200);

    const revoked = await laptop.send('POST', '/api/sessions/revoke', { handle: other?.handle });

    expect(revoked).toMatchObject({ status: 201 });
    expect(revoked.body).toEqual({ revoked: true });
    expect((await phone.send('GET', '/api/me')).status).toBe(401);
  });

  it("answers another user's session handle like an unknown one", async () => {
    t = await boot();
    const ada = new Browser(t.app);
    const eve = new Browser(t.app, '198.51.100.9');

    await ada.signIn();

    await t.auth.register({
      email: 'eve@example.com',
      password: PASSWORD,
      meta: { ip: '203.0.113.2' },
    });

    await eve.signIn('eve@example.com');

    const listed = await ada.send('GET', '/api/sessions');
    const [adaSession] = listed.body['sessions'] as { handle: string }[];

    for (const handle of [adaSession?.handle, 'not-a-handle']) {
      const answer = await eve.send('POST', '/api/sessions/revoke', { handle });

      expect(answer).toMatchObject({ status: 201, body: { revoked: false } });
    }

    expect((await ada.send('GET', '/api/me')).status).toBe(200);
  });
});
