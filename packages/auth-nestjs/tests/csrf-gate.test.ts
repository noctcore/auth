// csrfGate on its own and with CsrfMiddleware behind it: one request is judged
// once and handed one CSRF token, a request a later middleware rewrote to an
// unsafe method is judged again, a refused or failed request is never marked,
// exempt paths match exactly, and a gate on an app without AuthModule stops
// the boot.
import { Test } from '@nestjs/testing';
import { AuthConfigError } from '@noctcore/auth';
import type * as Core from '@noctcore/auth';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuthModule, csrfGate, type AuthModuleOptions } from '../src';
import { csrfPassed, csrfRewrittenToSafe, markCsrfPassed, type RawResponse } from '../src/request';
import { boot, Browser, CSRF_SECRET, makeAuth, ORIGIN, type Booted } from './support';

// The core's verdict and handout, spied: each call is one check of a request.
const spies = vi.hoisted(() => ({ verdict: vi.fn(), handout: vi.fn() }));

vi.mock('@noctcore/auth', async (load) => {
  const core = await load<typeof Core>();

  spies.verdict.mockImplementation(core.csrfRequestAllowed);
  spies.handout.mockImplementation(core.handOutCsrfToken);

  return { ...core, csrfRequestAllowed: spies.verdict, handOutCsrfToken: spies.handout };
});

let t: Booted | undefined;

beforeEach(() => {
  spies.verdict.mockClear();
  spies.handout.mockClear();
});

afterEach(async () => {
  await t?.app.close();
  t = undefined;
});

describe('csrfGate with CsrfMiddleware behind it', () => {
  it('checks an unsafe request once and hands a safe one one token', async () => {
    t = await boot({ beforeInit: (app) => app.use(csrfGate(app)) });
    const browser = new Browser(t.app);

    const visit = await browser.send('GET', '/api/health');

    expect(spies.handout).toHaveBeenCalledTimes(1);
    expect(visit.setCookies.filter((line) => line.startsWith('csrf=')).length).toBe(1);

    expect((await browser.signIn()).status).toBe(201);
    spies.verdict.mockClear();

    expect((await browser.send('POST', '/api/echo', { hello: 'world' })).status).toBe(201);
    expect(spies.verdict).toHaveBeenCalledTimes(1);
  });

  it('hands the token route the token the gate set', async () => {
    t = await boot({ beforeInit: (app) => app.use(csrfGate(app)) });
    const browser = new Browser(t.app);

    const answer = await browser.send('GET', '/api/csrf-token');

    expect(spies.handout).toHaveBeenCalledTimes(1);
    expect(answer.body['csrfToken']).toBe(browser.csrf);
  });

  it('leaves the check to the middleware when no gate is mounted', async () => {
    t = await boot();
    const browser = new Browser(t.app);

    await browser.signIn();
    spies.verdict.mockClear();

    expect((await browser.send('POST', '/api/echo', {})).status).toBe(201);
    expect(spies.verdict).toHaveBeenCalledTimes(1);
  });
});

describe('csrfGate on an app without AuthModule', () => {
  it('throws an AuthConfigError when mounted', async () => {
    const moduleRef = await Test.createTestingModule({}).compile();

    expect(() => csrfGate(moduleRef)).toThrow(AuthConfigError);
    expect(() => csrfGate(moduleRef)).toThrow(/csrfGate needs an app that imports AuthModule/);
  });
});

class Response implements RawResponse {
  statusCode = 200;
  body = '';
  readonly headers = new Map<string, number | string | readonly string[]>();

  getHeader(name: string) {
    return this.headers.get(name) as number | string | string[] | undefined;
  }

  setHeader(name: string, value: number | string | readonly string[]) {
    this.headers.set(name, value);
  }

  end(body = '') {
    this.body = body;
  }
}

const csrf = { secrets: [CSRF_SECRET], allowedOrigins: [ORIGIN], exempt: ['/open/webhook'] };
const crossSite = { origin: 'https://evil.example', 'sec-fetch-site': 'cross-site' };

async function gateFor(auth: AuthModuleOptions['auth']) {
  const moduleRef = await Test.createTestingModule({
    imports: [AuthModule.forRoot({ auth, trustedHops: 0, csrf })],
  }).compile();

  return csrfGate(moduleRef);
}

/** Runs one request through the gate alone. */
async function judge(
  gate: Awaited<ReturnType<typeof gateFor>>,
  method: string,
  url: string,
  headers: Record<string, string> = {},
) {
  const req = { method, url, headers };
  const res = new Response();
  const next = vi.fn();

  await gate(req, res, next);

  return { req, res, next };
}

describe('csrfGate on its own', () => {
  it('answers a refusal itself and never marks the refused request', async () => {
    const gate = await gateFor(makeAuth().auth);
    const { req, res, next } = await judge(gate, 'POST', '/api/echo', crossSite);

    expect(next).not.toHaveBeenCalled();
    expect(res.statusCode).toBe(403);
    expect(JSON.parse(res.body)).toEqual({ error: { code: 'forbidden' } });
    expect(csrfPassed(req)).toBe(false);
  });

  it('answers a store failure with a fixed 500, never next, and leaves the request unmarked', async () => {
    const { auth } = makeAuth();
    const logged: string[] = [];

    const failing = {
      ...auth,
      readSessionToken: () => 'a-token',
      validateRequest: () => Promise.reject(new Error('session key abc123 unreachable')),
      context: { ...auth.context, logger: { error: (message: string) => logged.push(message) } },
    };

    const gate = await gateFor(failing);

    for (const method of ['GET', 'POST']) {
      const { req, res, next } = await judge(gate, method, '/api/echo', { origin: ORIGIN });

      expect(next).not.toHaveBeenCalled();
      expect(res.statusCode).toBe(500);
      expect(JSON.parse(res.body)).toEqual({ error: { code: 'internal' } });
      expect(csrfPassed(req)).toBe(false);
    }

    expect(logged).toEqual([
      'CSRF middleware could not check the request',
      'CSRF middleware could not check the request',
    ]);
  });

  it('skips only the exact exempt path', async () => {
    const gate = await gateFor(makeAuth().auth);

    for (const url of ['/open/webhook', '/open/webhook?signature=1']) {
      const { req, next } = await judge(gate, 'POST', url, crossSite);

      expect(next).toHaveBeenCalledTimes(1);
      expect(csrfPassed(req)).toBe(true);
    }

    for (const url of ['/open/webhook/', '/OPEN/webhook', '/open/%77ebhook', '/open/webhooks']) {
      const { res, next } = await judge(gate, 'POST', url, crossSite);

      expect(next).not.toHaveBeenCalled();
      expect(res.statusCode).toBe(403);
    }
  });

  it('does not count a safe verdict for the unsafe method a request was rewritten to', () => {
    const req = { method: 'GET', headers: {} };

    markCsrfPassed(req);
    expect(csrfPassed(req)).toBe(true);

    req.method = 'HEAD';
    expect(csrfPassed(req)).toBe(true);

    req.method = 'POST';
    expect(csrfPassed(req)).toBe(false);

    const unsafe = { method: 'POST', headers: {} };

    markCsrfPassed(unsafe);
    unsafe.method = 'GET';
    expect(csrfPassed(unsafe)).toBe(true);

    // No method at all reads as GET, as everywhere else in the module.
    const bare: { method?: string; headers: Record<string, string> } = { headers: {} };

    markCsrfPassed(bare);
    expect(csrfPassed(bare)).toBe(true);
  });

  it('tells a request judged unsafe and rewritten to a safe method from every other', () => {
    const req: { method?: string; headers: Record<string, string> } = {
      method: 'POST',
      headers: {},
    };

    expect(csrfRewrittenToSafe(req)).toBe(false);

    // An exempt path ran no check, so it is not one that passed the unsafe check.
    markCsrfPassed(req);
    expect(csrfRewrittenToSafe(req)).toBe(false);

    req.method = 'GET';
    expect(csrfRewrittenToSafe(req)).toBe(false);

    req.method = 'POST';
    markCsrfPassed(req, true);
    expect(csrfRewrittenToSafe(req)).toBe(false);

    req.method = 'GET';
    expect(csrfRewrittenToSafe(req)).toBe(true);

    // No method at all reads as GET.
    delete req.method;
    expect(csrfRewrittenToSafe(req)).toBe(true);

    const safe = { method: 'GET', headers: {} };

    markCsrfPassed(safe, true);
    expect(csrfRewrittenToSafe(safe)).toBe(false);
  });
});

describe('csrfGate under a global prefix', () => {
  it('judges the full path, the prefix included', async () => {
    t = await boot({
      globalPrefix: { prefix: 'v1', exclude: [] },
      options: { csrf: { ...csrf, exempt: ['/v1/open/webhook'] } },
      beforeInit: (app) => app.use(csrfGate(app)),
    });

    const page = new Browser(t.app);

    const visit = await page.send('GET', '/v1/api/health');

    expect(visit.status).toBe(200);
    expect(spies.handout).toHaveBeenCalledTimes(1);

    expect((await page.send('POST', '/v1/open/webhook', {}, crossSite)).status).toBe(201);
    expect((await page.send('POST', '/v1/api/echo', {}, crossSite)).status).toBe(403);
  });
});

describe('csrfGate with a method override behind it', () => {
  it('hands no token to a request rewritten to an unsafe method', async () => {
    t = await boot({
      beforeInit: (app) => {
        app.use(csrfGate(app));

        app.use((req: { method: string }, _res: unknown, next: () => void) => {
          req.method = 'POST';
          next();
        });
      },
    });

    const page = new Browser(t.app);

    // The GET is rewritten too: the gate hands out the cookie, the token route refuses.
    await page.send('GET', '/api/health');

    const answer = await page.send('GET', '/api/csrf-token');

    expect(answer.status).toBe(500);
    expect(answer.body).not.toHaveProperty('csrfToken');
  });

  describe('a POST rewritten to GET behind the gate', () => {
    const overrideToGet = (
      app: Parameters<NonNullable<Parameters<typeof boot>[0]>['beforeInit'] & object>[0],
    ) => {
      app.use(csrfGate(app));

      app.use(
        (
          req: { method: string; headers: Record<string, string | undefined> },
          _res: unknown,
          next: () => void,
        ) => {
          if (req.headers['x-http-method-override'] === 'GET') req.method = 'GET';

          next();
        },
      );
    };

    it('answers the token route with 403 and no token, never a 500', async () => {
      t = await boot({ beforeInit: overrideToGet });

      const page = new Browser(t.app);

      await page.send('GET', '/api/health');

      const answer = await page.send(
        'POST',
        '/api/csrf-token',
        {},
        { 'x-http-method-override': 'GET' },
      );

      expect(answer.status).toBe(403);
      expect(answer.body).toEqual({ error: { code: 'forbidden' } });
      expect(answer.setCookies).toEqual([]);
      expect(answer.headers['cache-control']).toBe('private, no-store');
    });

    it('still refuses the gate-failing POST before the rewrite', async () => {
      t = await boot({ beforeInit: overrideToGet });

      const page = new Browser(t.app);

      await page.send('GET', '/api/health');

      const answer = await page.send(
        'POST',
        '/api/csrf-token',
        {},
        { 'x-http-method-override': 'GET', 'x-csrf-token': null },
      );

      expect(answer).toMatchObject({ status: 403, body: { error: { code: 'forbidden' } } });
      expect(answer.body).not.toHaveProperty('csrfToken');
    });

    it('keeps the setup error on an exempt path, where no check ran', async () => {
      t = await boot({ beforeInit: overrideToGet });

      const page = new Browser(t.app);

      await page.send('GET', '/api/health');

      const answer = await page.send(
        'POST',
        '/open/webhook',
        {},
        { 'x-http-method-override': 'GET' },
      );

      expect(answer.status).toBe(500);
      expect(answer.body).not.toHaveProperty('csrfToken');
    });

    it('leaves a rewritten request on an ordinary route to its handler', async () => {
      t = await boot({ beforeInit: overrideToGet });

      const page = new Browser(t.app);

      await page.send('GET', '/api/health');

      expect(
        (await page.send('POST', '/api/health', {}, { 'x-http-method-override': 'GET' })).status,
      ).toBe(200);
    });
  });
});
