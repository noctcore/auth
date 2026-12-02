// csrfGate and CsrfMiddleware together: one request is judged once and handed
// one CSRF token, and a gate on an app without AuthModule stops the boot.
import { Test } from '@nestjs/testing';
import { AuthConfigError } from '@noctcore/auth';
import type * as Core from '@noctcore/auth';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { csrfGate } from '../src';
import { boot, Browser, type Booted } from './support';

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
