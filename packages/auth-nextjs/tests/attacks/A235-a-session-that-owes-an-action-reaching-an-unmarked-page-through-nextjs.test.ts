// A235: a session that owes an action reaching an unmarked page, Server
// Action or Route Handler, on Next.js.
//
// `auth.accounts.requireAction` puts an account in a restricted standing: it
// still signs in, so the user can reach the page that finishes the action
// (a forced password change, your terms). If the adapter's guard does not
// read the pending actions, that session reaches every guarded page, action
// and route; if it reads them from the request, the client clears them.
//
// Stopped by: auth-nextjs src/state.ts (`guard`, behind `requireSession`,
//   `requireRole`, `action()` and `route()`, refuses a session with pending
//   actions with `action_required` unless its `allowActions` names one of
//   them or `'*'`; the actions come from validation on this request, never
//   from the request; `allowActions` that is not a list of action names
//   throws where the guard is defined), src/action.ts (an `optional` action
//   or route is not refused, but one whose `allowActions` does not name the
//   actions gets `signedIn: null`, as for a visitor), and src/route.ts (403
//   for `action_required`). `getSession()` applies no guard: a page that
//   reads it gets the session with its `pendingActions`.
// Learn: Sessions and expiry (/auth/learn/sessions-and-expiry/)
import { AuthConfigError } from '@noctcore/auth';
import { describe, expect, it } from 'vitest';
import { Browser, issue, roles, setup } from '../support';

const MINUTE = 60 * 1000;

async function signedIn() {
  const env = setup();
  const issued = await issue(env.auth);
  const { userId } = issued.session;
  const browser = new Browser();

  browser.hold(issued);
  // A page load hands out the CSRF cookie, bound to the session.
  await browser.fetch(env.next.route(() => new Response('page'), { session: 'optional' }));

  const owe = async (action: string) => {
    expect(await env.auth.accounts.requireAction({ userId, action, actor: 'admin-1' })).toEqual({
      result: 'required',
    });
  };

  return { ...env, userId, browser, owe };
}

const REFUSED = { ok: false, code: 'action_required' };

describe('A235: a session that owes an action through Next.js', () => {
  it('refuses every page, action and route not marked for the action it owes', async () => {
    const { next, browser, owe } = await signedIn();
    const ran: string[] = [];

    const route = next.route(() => {
      ran.push('route');

      return new Response('ok');
    });

    const terms = next.route(
      () => {
        ran.push('terms');

        return new Response('ok');
      },
      { allowActions: ['accept-terms'] },
    );

    const action = next.action(async (_ctx, _form: FormData) => {
      ran.push('action');

      return { ok: true as const };
    });

    await owe('change-password');

    expect(await browser.render(() => next.requireSession())).toEqual(REFUSED);

    expect(
      await browser.render(() => next.requireSession({ allowActions: ['accept-terms'] })),
    ).toEqual(REFUSED);

    for (const handler of [route, terms]) {
      const response = await browser.fetch(handler);

      expect(response.status).toBe(403);
      expect(await response.json()).toEqual({ error: { code: 'action_required' } });
    }

    expect(await browser.act(action, [browser.form()] as const)).toEqual(REFUSED);
    expect(ran).toEqual([]);
  });

  it('lets it reach the marked ones, which keep their own requirements', async () => {
    const { next, clock, userId, browser, owe } = await signedIn();

    const route = next.route(() => new Response('ok'), { allowActions: ['change-password'] });

    const action = next.action(
      async (ctx, _form: FormData) => ctx.signedIn.session.pendingActions,
      {
        allowActions: ['*'],
      },
    );

    await owe('change-password');

    const page = await browser.render(() =>
      next.requireSession({ allowActions: ['change-password'], freshAuth: true }),
    );

    expect(page).toMatchObject({
      ok: true,
      value: { session: { pendingActions: ['change-password'] } },
    });

    expect((await browser.fetch(route)).status).toBe(200);
    expect(await browser.act(action, [browser.form()] as const)).toEqual(['change-password']);

    roles.set(userId, []);

    expect(
      await browser.render(() => next.requireRole('admin', { allowActions: ['change-password'] })),
    ).toEqual({ ok: false, code: 'forbidden' });

    clock.advance(11 * MINUTE);

    expect(
      await browser.render(() =>
        next.requireSession({ allowActions: ['change-password'], freshAuth: true }),
      ),
    ).toEqual({ ok: false, code: 'fresh_auth_required' });

    roles.delete(userId);
  });

  it('hands it to an optional entry as nobody signed in, and to a marked one as itself', async () => {
    const { next, userId, browser, owe } = await signedIn();

    const caller = next.route(
      (_request, { signedIn }) => Response.json({ user: signedIn?.user.id ?? null }),
      { session: 'optional' },
    );

    const terms = next.route(
      (_request, { signedIn }) => Response.json({ user: signedIn?.user.id ?? null }),
      { session: 'optional', allowActions: ['accept-terms'] },
    );

    const action = next.action(async ({ signedIn }, _form: FormData) => signedIn?.user.id ?? null, {
      session: 'optional',
    });

    const signOut = next.action(
      async ({ signOut: end }, _form: FormData) => {
        await end();

        return 'signed out';
      },
      { session: 'optional' },
    );

    expect(await (await browser.fetch(caller)).json()).toEqual({ user: userId });

    await owe('accept-terms');

    const visitor = await browser.fetch(caller);

    expect(visitor.status).toBe(200);
    expect(await visitor.json()).toEqual({ user: null });
    expect(await (await browser.fetch(terms)).json()).toEqual({ user: userId });
    expect(await browser.act(action, [browser.form()] as const)).toBeNull();

    // signOut reads the session cookie, so it still ends that session.
    expect(await browser.act(signOut, [browser.form()] as const)).toBe('signed out');
    expect(await (await browser.fetch(terms)).json()).toEqual({ user: null });
    expect(await browser.render(() => next.getSession())).toBeNull();
  });

  it('opens nothing for a header, a cookie or a form field that claims the action is done', async () => {
    const { next, browser, owe } = await signedIn();
    const route = next.route(() => new Response('ok'));
    const action = next.action(async (_ctx, _form: FormData) => ({ ok: true as const }));

    await owe('change-password');

    const claims = { 'x-pending-actions': '', 'x-action': 'change-password' };

    expect(await browser.render(() => next.requireSession(), claims)).toEqual(REFUSED);
    expect((await browser.fetch(route, 'GET', claims)).status).toBe(403);

    browser.cookies.set('pendingActions', '');

    expect(
      await browser.act(
        action,
        [browser.form({ pendingActions: '', cleared: 'true' })] as const,
        claims,
      ),
    ).toEqual(REFUSED);
  });

  it('reads the actions on every request, so a change applies without a new sign-in', async () => {
    const { auth, next, userId, browser, owe } = await signedIn();

    expect((await browser.render(() => next.requireSession())).ok).toBe(true);

    await owe('accept-terms');
    expect(await browser.render(() => next.requireSession())).toEqual(REFUSED);

    expect(
      (await browser.render(() => next.requireSession({ allowActions: ['accept-terms'] }))).ok,
    ).toBe(true);

    expect(await auth.accounts.clearAction({ userId, action: 'accept-terms' })).toEqual({
      result: 'cleared',
    });

    expect((await browser.render(() => next.requireSession())).ok).toBe(true);
  });

  it('refuses allowActions that is not a list of action names where the guard is defined', async () => {
    const { next, browser } = await signedIn();
    const message = "allowActions must be a non-empty list of action names or '*'";

    for (const allowActions of [[], ['Accept Terms'], 'change-password', [''], [3]]) {
      expect(() => next.route(() => new Response(''), { allowActions } as never)).toThrow(
        new AuthConfigError(message),
      );

      expect(() => next.action(() => 'ran', { allowActions } as never)).toThrow(
        new AuthConfigError(message),
      );

      await expect(
        browser.render(() => next.requireSession({ allowActions } as never)),
      ).rejects.toThrow(new AuthConfigError(message));
    }

    expect(() =>
      next.route(() => new Response(''), { allowActions: ['accept-terms', '*'] }),
    ).not.toThrow();
  });
});
