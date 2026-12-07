// A123: reaching protected Next.js data by skipping the proxy (middleware).
//
// The proxy runs in front of routing and can be skipped: a matcher that
// misses a path (a Route Handler under `/api`, a `_next/data` route), a
// deployment that does not run it, or a bypass bug in Next.js itself
// (CVE-2025-29927: a forged `x-middleware-subrequest` header skipped
// middleware entirely). An attacker who skips it, or passes its presence
// check with any cookie at all, must still be refused by the page, the
// Server Action and the Route Handler.
//
// Stopped by: auth-nextjs src/route.ts and src/action.ts (every wrapped
//   entry validates the session through the core before its body runs),
//   src/create.ts (`requireSession` validates on the server, never trusting
//   that a proxy ran), src/proxy.ts (a presence check only: it reads no store
//   and its name says so). The peer range starts at a Next.js release with
//   the known middleware bypass fixes.
// Learn: Build, "Use with Next.js"; core A006
import { describe, expect, it } from 'vitest';
import { Browser, issue, META, setup } from '../support';

const BYPASS = {
  'x-middleware-subrequest': 'middleware:middleware:middleware:middleware:middleware',
};

describe('A123: skipping the Next.js proxy', () => {
  it('refuses a protected Route Handler called with no proxy in front, or a forged bypass header', async () => {
    const { next } = setup();
    let ran = 0;

    const data = next.route(() => {
      ran += 1;

      return Response.json({ secret: 'account data' });
    });

    const attacker = new Browser();

    for (const overrides of [{}, BYPASS]) {
      const response = await attacker.fetch(data, 'GET', overrides);

      expect(response.status).toBe(401);
      expect(await response.text()).not.toContain('account data');
    }

    expect(ran).toBe(0);
  });

  it('refuses any session cookie that passes the presence check but not the core', async () => {
    const { auth, next } = setup();
    const issued = await issue(auth);
    const proxy = next.presenceProxy({ protect: ['/account'], signIn: '/login' });
    const attacker = new Browser();

    // A cookie that only looks like a session, and one the core revoked.
    for (const value of ['forged', issued.token]) {
      if (value === issued.token) await auth.logout({ token: issued.token, meta: META });

      attacker.cookies.set(auth.cookieName, value);

      const { NextRequest } = await import('next/server');

      const passed = proxy(
        new NextRequest('http://app.test/account', {
          headers: { cookie: attacker.cookieHeader() },
        }),
      );

      // The proxy lets it through: it is not the check.
      expect(passed.headers.get('location')).toBeNull();

      expect(await attacker.render(() => next.requireSession())).toEqual({
        ok: false,
        code: 'session_expired',
      });

      expect((await attacker.fetch(next.route(() => new Response('data')))).status).toBe(401);
    }
  });

  it('refuses a page render and a Server Action that no proxy saw', async () => {
    const { next } = setup();
    const attacker = new Browser();
    let ran = 0;

    const deleteAccount = next.action(
      async () => {
        ran += 1;

        return 'deleted';
      },
      { csrf: 'origin' },
    );

    expect(await attacker.render(() => next.requireSession(), BYPASS)).toEqual({
      ok: false,
      code: 'session_expired',
    });

    expect(await attacker.act(deleteAccount, [] as const, BYPASS)).toEqual({
      ok: false,
      code: 'session_expired',
    });

    expect(ran).toBe(0);
  });
});
