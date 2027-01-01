// A233: a session that owes an action reaching an unmarked route, on Nest.
//
// `auth.accounts.requireAction` puts an account in a restricted standing: it
// still signs in, so the user can reach the page that finishes the action
// (a forced password change, your terms). If the guard does not read the
// pending actions, that session reaches every route, and the requirement
// means nothing; if it reads them from the request, the client clears them.
//
// Stopped by: auth-nestjs src/session.guard.ts (a session with pending
//   actions reaches only a route, or a controller, marked `@PendingAction()`
//   for one of them; anything else answers 403 `action_required`, read from
//   the store by validation on this request, never from the request) and
//   src/decorators.ts (the marker opens nothing else: roles and fresh-auth
//   still apply, and a name that is not an action name throws). A
//   `@Public()` route is not refused, but one not marked for the action
//   gets no session: `@CurrentSession()` and `@CurrentUser()` are null.
// Learn: Sessions and expiry (/auth/learn/sessions-and-expiry/)
import { Body, Controller, Get, HttpException, Inject, Post, Res } from '@nestjs/common';
import {
  AuthConfigError,
  toPublicError,
  type AuthUser,
  type RequestMeta,
  type ValidatedSession,
} from '@noctcore/auth';
import { afterEach, describe, expect, it } from 'vitest';
import {
  AUTH,
  AuthMeta,
  CurrentSession,
  CurrentUser,
  describeRoutes,
  PendingAction,
  Public,
  RequireFreshAuth,
  RequireRole,
  SessionCookies,
} from '../../src';
import { AccountController, boot, Browser, PASSWORD, type Booted, type TestAuth } from '../support';

const MINUTE = 60 * 1000;
const NEW_PASSWORD = 'a different horse battery staple';

@PendingAction('change-password')
@Controller('account')
class PasswordController {
  constructor(
    @Inject(AUTH) private readonly auth: TestAuth,
    @Inject(SessionCookies) private readonly cookies: SessionCookies,
  ) {}

  @PendingAction('accept-terms')
  @Get('status')
  status(@CurrentSession() session: ValidatedSession<unknown>) {
    return { pending: session.pendingActions ?? [] };
  }

  @Post('password')
  async change(
    @Body() body: { current?: string; next?: string },
    @CurrentSession() session: ValidatedSession<Record<string, never>>,
    @AuthMeta() meta: RequestMeta,
    @Res({ passthrough: true }) res: unknown,
  ) {
    const result = await this.auth.changePassword({
      session,
      currentPassword: body.current ?? '',
      newPassword: body.next ?? '',
      meta,
    });

    if (!result.ok) throw new HttpException({ error: toPublicError(result) }, 400);

    return this.cookies.set(res, result.value);
  }

  @RequireRole('admin')
  @Get('admin')
  admin() {
    return { admin: true };
  }

  @RequireFreshAuth()
  @Post('fresh')
  fresh() {
    return { fresh: true };
  }
}

@Controller('flow')
class FlowController {
  @PendingAction('*')
  @Get('any')
  any() {
    return { any: true };
  }

  @PendingAction('accept-terms')
  @Get('terms')
  terms() {
    return { terms: true };
  }

  @Get('other')
  other() {
    return { other: true };
  }

  @Public()
  @PendingAction('accept-terms')
  @Get('public-terms')
  publicTerms(
    @CurrentSession() session: ValidatedSession<unknown> | null,
    @CurrentUser() user: AuthUser | null,
  ) {
    return { pending: session?.pendingActions ?? null, user: user?.id ?? null };
  }
}

let t: Booted;

afterEach(async () => {
  await t.app.close();
});

async function signedIn() {
  t = await boot({ controllers: [AccountController, PasswordController, FlowController] });

  const browser = new Browser(t.app);

  await browser.signIn();

  return browser;
}

async function owe(action: string) {
  expect(
    await t.auth.accounts.requireAction({ userId: t.userId, action, actor: 'admin-1' }),
  ).toEqual({ result: 'required' });
}

const REFUSED = { status: 403, body: { error: { code: 'action_required' } } };

describe('A233: a session that owes an action through Nest', () => {
  it('refuses every route not marked for the action it owes', async () => {
    const browser = await signedIn();

    await owe('change-password');

    for (const [method, path] of [
      ['GET', '/api/me'],
      ['GET', '/api/sessions'],
      ['POST', '/api/echo'],
      ['POST', '/api/sensitive'],
      ['POST', '/api/reauthenticate'],
      ['GET', '/flow/other'],
      ['GET', '/flow/terms'],
    ] as const) {
      expect(await browser.send(method, path, method === 'POST' ? {} : undefined)).toMatchObject(
        REFUSED,
      );
    }
  });

  it('lets it reach the marked routes, which keep their own requirements', async () => {
    const browser = await signedIn();

    await owe('change-password');

    expect(await browser.send('GET', '/account/status')).toMatchObject({
      status: 200,
      body: { pending: ['change-password'] },
    });

    expect((await browser.send('GET', '/flow/any')).status).toBe(200);

    expect(await browser.send('GET', '/account/admin')).toMatchObject({
      status: 403,
      body: { error: { code: 'forbidden' } },
    });

    expect((await browser.send('POST', '/account/fresh', {})).status).toBe(201);

    t.clock.advance(11 * MINUTE);

    expect(await browser.send('POST', '/account/fresh', {})).toMatchObject({
      status: 403,
      body: { error: { code: 'fresh_auth_required' } },
    });
  });

  it('hands it to an unmarked public route as no session, and to a marked one as itself', async () => {
    const browser = await signedIn();

    expect(await browser.send('GET', '/api/whoami')).toMatchObject({ body: { user: t.userId } });

    await owe('accept-terms');

    expect(await browser.send('GET', '/api/whoami')).toMatchObject({
      status: 200,
      body: { user: null },
    });

    expect(await browser.send('GET', '/flow/public-terms')).toMatchObject({
      status: 200,
      body: { pending: ['accept-terms'], user: t.userId },
    });

    // A public sign-out reads the cookie, so it still ends the session.
    expect((await browser.send('POST', '/api/logout', {})).status).toBe(201);
    expect(await browser.send('GET', '/flow/terms')).toMatchObject({ status: 401 });
  });

  it('opens nothing for a header, a query or a body that claims the action is done', async () => {
    const browser = await signedIn();

    await owe('change-password');

    const claims = { 'x-pending-actions': '', 'x-action': 'change-password' };

    expect(await browser.send('GET', '/api/me?pendingActions=', undefined, claims)).toMatchObject(
      REFUSED,
    );

    expect(
      await browser.send('POST', '/api/echo', { pendingActions: [], cleared: true }, claims),
    ).toMatchObject(REFUSED);
  });

  it('reads the actions on every request, so a change applies without a new sign-in', async () => {
    const browser = await signedIn();

    expect((await browser.send('GET', '/api/me')).status).toBe(200);

    await owe('accept-terms');
    expect(await browser.send('GET', '/api/me')).toMatchObject(REFUSED);
    expect((await browser.send('GET', '/flow/terms')).status).toBe(200);

    expect(await t.auth.accounts.clearAction({ userId: t.userId, action: 'accept-terms' })).toEqual(
      { result: 'cleared' },
    );

    expect((await browser.send('GET', '/api/me')).status).toBe(200);
  });

  it('clears a forced change through the marked route, and the new session reaches the rest', async () => {
    const browser = await signedIn();

    await owe('change-password');

    expect(
      await browser.send('POST', '/account/password', { current: PASSWORD, next: PASSWORD }),
    ).toMatchObject({ status: 400, body: { error: { code: 'password_unchanged' } } });

    expect(await browser.send('GET', '/api/me')).toMatchObject(REFUSED);

    expect(
      (await browser.send('POST', '/account/password', { current: PASSWORD, next: NEW_PASSWORD }))
        .status,
    ).toBe(201);

    expect((await browser.send('GET', '/api/me')).status).toBe(200);
    expect(await t.auth.accounts.pendingActions(t.userId)).toEqual([]);
  });

  it('adds the marks of a handler and its controller, and lists them per route', async () => {
    const browser = await signedIn();

    await owe('accept-terms');

    expect(await browser.send('GET', '/account/status')).toMatchObject({
      status: 200,
      body: { pending: ['accept-terms'] },
    });

    expect(await browser.send('POST', '/account/fresh', {})).toMatchObject(REFUSED);

    const routes = describeRoutes(t.app);

    const marks = (path: string, method = 'GET') =>
      routes.find((route) => route.path === path && route.method === method)?.pendingActions;

    expect([...(marks('/account/status') ?? [])].sort()).toEqual([
      'accept-terms',
      'change-password',
    ]);

    expect(marks('/account/fresh', 'POST')).toEqual(['change-password']);
    expect(marks('/flow/any')).toEqual(['*']);
    expect(marks('/flow/other')).toEqual([]);
    expect(marks('/api/me')).toEqual([]);
  });

  it('refuses a marker with no action or a name that is not an action name', () => {
    expect(() => PendingAction()).toThrow(AuthConfigError);
    expect(() => PendingAction('Accept Terms')).toThrow(AuthConfigError);
    expect(() => PendingAction('change-password', '')).toThrow(AuthConfigError);
    expect(() => PendingAction('accept-terms', '*')).not.toThrow();
  });
});
