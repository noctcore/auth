// A114: making a Nest app read the body of a cross-site request it is about
// to refuse.
//
// A page on another site posts large bodies to the app. Nest middleware runs
// after Express's body parsers, so with only `CsrfMiddleware` each refused
// request is read and parsed first (up to the parser cap, 100 kB for Nest's
// JSON parser), and one over the cap is answered 413 by the parser, which
// also tells the page the request got that far. The order is the wrong way
// round for a request the CSRF check already knows to refuse.
//
// Stopped by: auth-nestjs src/csrf-gate.ts and src/csrf-check.ts: `csrfGate`,
//   mounted in `main.ts` before Nest adds its parsers (or before the app's
//   own), runs the module's CSRF check as plain Express middleware and
//   answers a refusal with the same 403 and fixed body before anything after
//   it reads the request; a request it lets through is marked with the method
//   it was judged under, so `CsrfMiddleware` does not check it again, unless
//   a middleware between them (a method override) rewrote a safe request to
//   an unsafe one: that one is judged again in full (src/request.ts).
// Learn: CSRF (/auth/learn/csrf/); Build: Use with NestJS; auth-nestjs A026
import type { NestExpressApplication } from '@nestjs/platform-express';
import { afterEach, describe, expect, it } from 'vitest';
import { csrfGate } from '../../src';
import { boot, Browser, type Booted } from '../support';

const FORBIDDEN = { error: { code: 'forbidden' } };
const crossSite = { origin: 'https://evil.example', 'sec-fetch-site': 'cross-site' };
// Over the 100 kB cap of Nest's default JSON parser.
const large = { blob: 'x'.repeat(200_000) };

let t: Booted;

afterEach(async () => {
  await t.app.close();
});

/** Mounts the gate, then a probe that records every request that got past it. */
function gateAndProbe(seen: string[]) {
  return (app: NestExpressApplication) => {
    app.use(csrfGate(app));

    app.use((req: { method: string }, _res: unknown, next: () => void) => {
      seen.push(req.method);
      next();
    });
  };
}

describe('A114: reading the body of a cross-site request before refusing it, on Nest', () => {
  it('without the gate, the parser reads the refused request first and answers 413', async () => {
    t = await boot();
    const page = new Browser(t.app);

    await page.send('GET', '/api/health');

    expect((await page.send('POST', '/api/echo', large, crossSite)).status).toBe(413);
  });

  it('with the gate ahead of the parsers, refuses with 403 before anything reads the body', async () => {
    const seen: string[] = [];

    t = await boot({ beforeInit: gateAndProbe(seen) });
    const page = new Browser(t.app);

    await page.send('GET', '/api/health');
    seen.length = 0;

    for (const override of [crossSite, { ...crossSite, origin: null }, { 'x-csrf-token': null }]) {
      expect(await page.send('POST', '/api/echo', large, override)).toMatchObject({
        status: 403,
        body: FORBIDDEN,
      });
    }

    expect(seen).toEqual([]);
  });

  it('refuses before the parsers an app adds itself with bodyParser off', async () => {
    const seen: string[] = [];

    t = await boot({
      bodyParser: false,
      beforeInit: (app) => {
        gateAndProbe(seen)(app);
        app.useBodyParser('json', { limit: '1kb' });
      },
    });

    const page = new Browser(t.app);

    await page.signIn();
    seen.length = 0;

    expect(await page.send('POST', '/api/echo', large, crossSite)).toMatchObject({
      status: 403,
      body: FORBIDDEN,
    });

    expect(seen).toEqual([]);

    // The page itself still gets through, and its body is parsed after the gate.
    expect(await page.send('POST', '/api/echo', { hello: 'world' })).toMatchObject({
      status: 201,
      body: { body: { hello: 'world' } },
    });

    expect(seen).toEqual(['POST']);
  });

  it('judges again a safe request a later middleware rewrote to an unsafe method', async () => {
    t = await boot({
      beforeInit: (app) => {
        app.use(csrfGate(app));

        // A method override (X-HTTP-Method-Override) mounted after the gate.
        app.use(
          (
            req: { method: string; headers: Record<string, string | undefined> },
            _res: unknown,
            next: () => void,
          ) => {
            const override = req.headers['x-http-method-override'];

            if (override) req.method = override;

            next();
          },
        );
      },
    });

    const victim = new Browser(t.app);

    await victim.signIn();

    // A cross-site GET the gate let through as safe, turned into a POST behind it.
    expect(
      await victim.send('GET', '/api/echo', undefined, {
        ...crossSite,
        'x-csrf-token': null,
        'x-http-method-override': 'POST',
      }),
    ).toMatchObject({ status: 403, body: FORBIDDEN });

    // The page's own rewritten request still passes the full check behind the gate.
    expect(
      (await victim.send('GET', '/api/echo', undefined, { 'x-http-method-override': 'POST' }))
        .status,
    ).toBe(201);
  });
});
