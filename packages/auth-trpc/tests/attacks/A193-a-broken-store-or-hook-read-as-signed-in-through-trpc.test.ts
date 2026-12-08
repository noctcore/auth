// A193: a broken store or a throwing hook read as signed in, through tRPC.
//
// The session store, the user's epoch, the activity write, the user lookup or
// an app hook (one that reads the counter store included) throws while a
// request's session is checked. A context or middleware that catches the
// error and carries on, with the half-read session as the caller or with
// "signed out but let through", hands a procedure a user nothing finished
// checking.
//
// Over HTTP (the fetch and the standalone Node adapters), every failure is
// answered `internal`: a `protectedProcedure` query and mutation, and a public
// query that reads `ctx.auth.user()`. A failure while validating fails the
// context, so every procedure of the request is refused; a failing user
// lookup fails the call that asked for the user. The store's message reaches
// neither the client nor the log. (The WebSocket per-call validation and the
// subscription revalidation have their own catch, tested with a failing
// `validateRequest` in `tests/websocket.test.ts` and A107, not here.)
//
// Stopped by: auth-trpc src/context.ts (`createAuthContext` turns an error
//   while resolving the request into `internal`, logged by its name),
//   src/middlewares.ts (`principalOf` awaits the user lookup before the
//   procedure, with no catch), the error formatter answering `internal`
//   without the message, core `validateRequest` letting the error out (A190).
// Learn: Build, "Use with tRPC"; Sessions and expiry
import { inspect } from 'node:util';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { boot, Browser, failure as failed, type Booted } from '../support';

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
  await t?.close();
  t = undefined;
});

/** The app, with hooks that pass until a test says which part fails. */
async function app(transport: 'fetch' | 'node') {
  const state: { failing: Failure | null; booted?: Booted } = { failing: null };

  const booted = await boot({
    transport,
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

describe('A193: a broken store or a throwing hook read as signed in, through tRPC', () => {
  for (const transport of ['fetch', 'node'] as const) {
    for (const failure of FAILURES) {
      it(`answers internal and names no caller when ${failure} throws (${transport})`, async () => {
        const { booted, fail, logged } = await app(transport);

        t = booted;

        const browser = new Browser(booted);

        await browser.signIn();

        // Signed in while everything answers.
        expect((await browser.client.me.query()).id).toBe(booted.userId);
        expect(await browser.client.whoami.query()).toEqual({ user: booted.userId });
        expect(await browser.client.sensitive.mutate()).toEqual({ done: true });

        fail(failure);

        const errors = [
          await failed(browser.client.me.query()),
          await failed(browser.client.whoami.query()),
          await failed(browser.client.sensitive.mutate()),
        ];

        for (const error of errors) {
          expect(error.message).toBe('internal');
          expect(error.data?.code).toBe('INTERNAL_SERVER_ERROR');
          expect(JSON.stringify(error.shape)).not.toContain(booted.userId);
          expect(JSON.stringify(error.shape)).not.toContain('10.0.0.5');
        }

        // `inspect` shows a logged Error's message, stack and cause, which JSON drops.
        expect(inspect(logged, { depth: null })).not.toContain('10.0.0.5');
      });
    }
  }
});
