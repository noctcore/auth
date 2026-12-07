// A182: reading a session token, a secret or a store key out of the RSC payload.
//
// Whatever a Server Component passes to a Client Component, and whatever a
// Server Action returns, is serialized into the RSC payload the browser
// downloads, and a page the attacker can load (their own, or a cached one)
// shows it. A helper that handed out the cookie token, the trusted-device
// token, the store key of the session (`session.id`, server-side only), a
// password hash, the CSRF secret or the auth secret would leak it the moment
// a page passed the helper's result along whole.
//
// Stopped by: auth-nextjs src/state.ts (`SignedIn` carries the session the
//   core validated and the user from the store: never the token, and
//   `session.id` is not enumerable, so React's serializer, like
//   `JSON.stringify`, never writes it), src/action.ts and src/route.ts (the
//   context gives a body the meta and the writers, never the session token;
//   its `deviceToken`, the trusted-device credential from an HttpOnly
//   cookie, is not enumerable either; a refusal carries only its code),
//   src/create.ts (`csrfToken` hands out the token the browser already
//   holds, never a secret). The example app's end to end suite renders real
//   pages and greps the real RSC payload.
// Learn: Build, "Use with Next.js"; Why tokens are hashed
import { describe, expect, it } from 'vitest';
import { AUTH_SECRET, Browser, CSRF_SECRET, issue, PASSWORD, setup } from '../support';

/** Every value that must never reach a page, for one signed-in browser. */
async function secretsOf() {
  const ctx = setup();
  const issued = await issue(ctx.auth);
  const browser = new Browser();

  browser.hold(issued);

  const secrets = [
    issued.token,
    issued.session.id,
    issued.deviceCookie.value,
    PASSWORD,
    'plain$v1$',
    CSRF_SECRET,
    AUTH_SECRET,
  ];

  return { ...ctx, browser, secrets };
}

/** What React writes for a value passed to a Client Component: own enumerable data only. */
const serialized = (value: unknown): string => JSON.stringify(value) ?? '';

describe('A182: secrets in the RSC payload', () => {
  it('puts none in what getSession and requireSession return, passed along whole', async () => {
    const { next, browser, secrets } = await secretsOf();

    const page = await browser.render(async () => ({
      signedIn: await next.getSession(),
      required: await next.requireSession(),
      cloned: structuredClone(await next.getSession()),
    }));

    expect(page.signedIn).not.toBeNull();

    for (const secret of secrets) expect(serialized(page)).not.toContain(secret);
  });

  it('puts none in the context of an action or a route returned whole, or in a refusal', async () => {
    const { next, browser, secrets } = await secretsOf();

    await browser.fetch(next.route(() => new Response('page')));

    const leaky = next.action(async (ctx, _form: FormData) => ctx);
    const route = next.route((_request, ctx) => Response.json(ctx));
    const refused = next.action(async () => 'never', { role: 'admin', csrf: 'origin' });

    const returned = serialized(await browser.act(leaky, [browser.form()] as const));
    const answered = await (await browser.fetch(route)).text();
    const refusal = serialized(await browser.act(refused, [] as const));

    for (const secret of secrets) {
      expect(returned).not.toContain(secret);
      expect(answered).not.toContain(secret);
      expect(refusal).not.toContain(secret);
    }
  });

  it('hands a page the CSRF token the browser holds, never a secret', async () => {
    const { next, browser, secrets } = await secretsOf();

    await browser.fetch(next.route(() => new Response('page')));

    const token = await browser.render(() => next.csrfToken());

    expect(token).toBe(browser.cookie('csrf'));

    for (const secret of secrets) expect(token).not.toContain(secret);
  });
});
