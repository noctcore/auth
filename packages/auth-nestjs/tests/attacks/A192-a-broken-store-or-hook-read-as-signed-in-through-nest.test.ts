// A192: a broken store or a throwing hook read as signed in, through NestJS.
//
// The session store, the user's epoch, the activity write, the user lookup or
// an app hook (one that reads the counter store included) throws while the
// guard checks a request. A guard that catches the error and lets the
// request through, or treats the half-read session as the caller, hands a
// route a user nothing finished checking.
//
// Every failure is answered with the fixed 500 `internal`: a protected route,
// a `@Public()` route that reads `@CurrentUser()`, and a POST through the CSRF
// middleware (which validates the session first). No protected route answers
// and no user reaches a public one; the store's message reaches neither the
// response nor the log.
//
// Stopped by: auth-nestjs src/session.guard.ts (`canActivate` turns any
//   error but an `HttpException` into a 500 `internal`, logged by its name,
//   on a public route too, before `setPrincipal` names a caller),
//   src/csrf-check.ts (the same 500 when the session read fails), core
//   `validateRequest` letting the error out (A190).
// Learn: Build, "Use with NestJS"; Sessions and expiry
import { inspect } from 'node:util';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { boot, Browser, type Booted } from '../support';

const OUTAGE = 'ECONNREFUSED redis://user:pw@10.0.0.5';

const FAILURES = [
  'the session lookup',
  'the epoch read',
  'the activity write',
  'the user lookup',
  'an onSessionValidate hook',
  'a sessionStanding hook',
  'a counter read in a hook',
] as const;

type Failure = (typeof FAILURES)[number];

let t: Booted | undefined;

afterEach(async () => {
  vi.restoreAllMocks();
  await t?.app.close();
  t = undefined;
});

/** The app, with hooks that pass until a test says which part fails. */
async function app() {
  const state: { failing: Failure | null; booted?: Booted } = { failing: null };

  const booted = await boot({
    hooks: {
      onSessionValidate: async ({ session }) => {
        if (state.failing === 'an onSessionValidate hook') throw new Error(OUTAGE);

        // A per-user request budget, kept in the counter store.
        await state.booted?.stores.counters.increment(`requests:${session.userId}`, 60_000);
      },
      sessionStanding: () => {
        if (state.failing === 'a sessionStanding hook') throw new Error(OUTAGE);
      },
    },
  });

  state.booted = booted;

  const logged: unknown[] = [];

  vi.spyOn(booted.auth.context.logger, 'error').mockImplementation((...args) => {
    logged.push(args);
  });

  const outage = () => Promise.reject(new Error(OUTAGE));
  const { sessions, users, counters } = booted.stores;

  // The store call each failure breaks; a hook failure breaks none.
  const breaks: Partial<Record<Failure, () => void>> = {
    'the session lookup': () => vi.spyOn(sessions, 'get').mockImplementation(outage),
    'the epoch read': () => vi.spyOn(sessions, 'getEpoch').mockImplementation(outage),
    'the user lookup': () => vi.spyOn(users, 'findById').mockImplementation(outage),
    'a counter read in a hook': () => vi.spyOn(counters, 'increment').mockImplementation(outage),
    'the activity write': () => {
      vi.spyOn(sessions, 'touch').mockImplementation(outage);
      // Past the touch interval (60 s), well inside the idle timeout.
      booted.clock.advance(2 * 60_000);
    },
  };

  function fail(failure: Failure): void {
    state.failing = failure;
    breaks[failure]?.();
  }

  return { booted, fail, logged };
}

const INTERNAL = { status: 500, body: { error: { code: 'internal' } } };

describe('A192: a broken store or a throwing hook read as signed in, through NestJS', () => {
  for (const failure of FAILURES) {
    it(`answers 500 internal and names no caller when ${failure} throws`, async () => {
      const { booted, fail, logged } = await app();

      t = booted;

      const browser = new Browser(booted.app);

      await browser.signIn();

      // Signed in while everything answers.
      expect((await browser.send('GET', '/api/me')).body).toMatchObject({ user: booted.userId });
      expect((await browser.send('GET', '/api/whoami')).body).toEqual({ user: booted.userId });

      fail(failure);

      const answers = [
        await browser.send('GET', '/api/me'),
        await browser.send('GET', '/api/whoami'),
        await browser.send('POST', '/api/echo', { value: 1 }),
      ];

      for (const answer of answers) {
        expect(answer).toMatchObject(INTERNAL);
        expect(JSON.stringify(answer.body)).not.toContain(booted.userId);
        expect(JSON.stringify(answer.body)).not.toContain('10.0.0.5');
      }

      expect(logged).not.toEqual([]);
      // `inspect` shows a logged Error's message, stack and cause, which JSON drops.
      expect(inspect(logged, { depth: null })).not.toContain('10.0.0.5');
    });
  }
});
