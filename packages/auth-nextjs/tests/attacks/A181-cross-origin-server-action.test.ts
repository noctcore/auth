// A181: calling a Next.js Server Action from another origin.
//
// A Server Action is a public POST endpoint: its id is in the page's
// JavaScript, and any page can post to it with the user's cookies when the
// browser sends them (a sibling subdomain is same-site, so `SameSite=Lax`
// does not stop it; neither does an old browser or a form with a top-level
// navigation). The attacker posts from a foreign origin, from a sibling, with
// no Origin at all or the `null` Origin (a sandboxed frame), with a form that
// carries no token, or with a token minted for another browser.
//
// Stopped by: auth-nextjs src/action.ts (every wrapped action runs the CSRF
//   check before the session is read or the body runs), src/csrf.ts (the
//   core's `csrfRequestAllowed`: the Origin allowlist, `Sec-Fetch-Site`, and
//   the double-submit token from the form field, bound to this session or
//   pre-session; `csrfOriginAllowed` for an action that opted out of the
//   token, which still refuses every case here but the token ones).
// Learn: CSRF (/auth/learn/csrf/); core A008; auth-nestjs A026; auth-trpc A033
import { describe, expect, it } from 'vitest';
import { Browser, issue, setup } from '../support';

const FOREIGN: Record<string, Record<string, string | null>> = {
  'a foreign origin': { origin: 'https://evil.example', 'sec-fetch-site': 'cross-site' },
  'a foreign origin with no fetch metadata': {
    origin: 'https://evil.example',
    'sec-fetch-site': null,
  },
  'a sibling subdomain': { origin: 'http://evil.app.test', 'sec-fetch-site': 'same-site' },
  'the allowed origin, but cross-site': { 'sec-fetch-site': 'cross-site' },
  'no Origin': { origin: null },
  'the null Origin': { origin: 'null' },
};

async function victim() {
  const ctx = setup();
  const issued = await issue(ctx.auth);
  const browser = new Browser();

  browser.hold(issued);
  await browser.fetch(ctx.next.route(() => new Response('page')));

  return { ...ctx, browser };
}

describe('A181: a cross-origin Server Action', () => {
  it.each(Object.entries(FOREIGN))(
    'refuses %s, even with the right token',
    async (_name, headers) => {
      const { next, browser } = await victim();
      let ran = 0;

      const transfer = next.action(async (_ctx, _form: FormData) => {
        ran += 1;

        return 'sent';
      });

      const plain = next.action(
        async () => {
          ran += 1;

          return 'sent';
        },
        { csrf: 'origin' },
      );

      expect(await browser.act(transfer, [browser.form()] as const, headers)).toEqual({
        ok: false,
        code: 'forbidden',
      });

      expect(await browser.act(plain, [] as const, headers)).toEqual({
        ok: false,
        code: 'forbidden',
      });

      expect(ran).toBe(0);
    },
  );

  it('refuses a same-origin form that carries no token, or another browser token', async () => {
    const { next, browser } = await victim();
    const attacker = new Browser();

    await attacker.fetch(next.route(() => new Response('page'), { session: 'optional' }));

    const transfer = next.action(async (_ctx, _form: FormData) => 'sent');

    expect(await browser.act(transfer, [new FormData()] as const)).toEqual({
      ok: false,
      code: 'forbidden',
    });

    expect(await browser.act(transfer, [attacker.form()] as const)).toEqual({
      ok: false,
      code: 'forbidden',
    });

    // The page's own form still works.
    expect(await browser.act(transfer, [browser.form()] as const)).toBe('sent');
  });

  it('refuses a sign-in posted from another origin (login CSRF)', async () => {
    const { next } = setup();
    const victimBrowser = new Browser();

    await victimBrowser.fetch(next.route(() => new Response('page'), { session: 'optional' }));

    let ran = 0;

    const login = next.action(
      async (_ctx, _form: FormData) => {
        ran += 1;

        return 'signed in';
      },
      { session: 'optional' },
    );

    expect(
      await victimBrowser.act(login, [victimBrowser.form()] as const, FOREIGN['a foreign origin']),
    ).toEqual({ ok: false, code: 'forbidden' });

    expect(ran).toBe(0);
  });
});
