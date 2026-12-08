// A191: a broken store or a throwing hook read as signed in, through Next.js.
//
// The session store, the user's epoch, the activity write, the user lookup or
// an app hook (one that reads the counter store included) throws while the
// adapter reads a request's session. A helper that catches the error and
// answers with the half-read session, or lets a wrapped entry run as if the
// check passed, hands a page, a Server Action or a Route Handler a user
// nothing finished checking.
//
// Every failure reads as signed out or as `internal`, never signed in:
// `requireSession` answers `{ ok: false, code: 'internal' }`, `getSession`
// answers null, a wrapped Route Handler answers 500 `internal` (one with
// `session: 'optional'` too) and a wrapped Server Action answers
// `{ ok: false, code: 'internal' }`, neither body running. The store's message
// is never logged.
//
// Stopped by: auth-nextjs src/create.ts (`readState` turns a failed read into
//   null, logged by the error's name; `requireSession` answers `internal` for
//   it, `getSession` null), src/action.ts (`checkEntry` answers `internal`
//   for any error while checking, before `session: 'optional'` is
//   considered), src/route.ts (500 for `internal`), core `validateRequest`
//   letting the error out (A190).
// Learn: Build, "Use with Next.js"; Sessions and expiry
import { inspect } from 'node:util';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Browser, issue, setup } from '../support';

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

afterEach(() => {
  vi.restoreAllMocks();
});

/** The app, with hooks that pass until a test says which part fails. */
function app() {
  const state: { failing: Failure | null; env?: ReturnType<typeof setup> } = { failing: null };

  const env = setup(
    {},
    { secure: false },
    {
      onSessionValidate: async ({ session }) => {
        if (state.failing === 'an onSessionValidate hook') throw new Error(OUTAGE);

        // A per-user request budget, kept in the counter store.
        await state.env?.stores.counters.increment(`requests:${session.userId}`, 60_000);
      },
      sessionStanding: () => {
        if (state.failing === 'a sessionStanding hook') throw new Error(OUTAGE);
      },
    },
  );

  state.env = env;

  const logged: unknown[] = [];

  vi.spyOn(env.auth.context.logger, 'error').mockImplementation((...args) => {
    logged.push(args);
  });

  const outage = () => Promise.reject(new Error(OUTAGE));
  const { sessions, users, counters } = env.stores;

  // The store call each failure breaks; a hook failure breaks none.
  const breaks: Partial<Record<Failure, () => void>> = {
    'the session lookup': () => vi.spyOn(sessions, 'get').mockImplementation(outage),
    'the epoch read': () => vi.spyOn(sessions, 'getEpoch').mockImplementation(outage),
    'the user lookup': () => vi.spyOn(users, 'findById').mockImplementation(outage),
    'a counter read in a hook': () => vi.spyOn(counters, 'increment').mockImplementation(outage),
    'the activity write': () => {
      vi.spyOn(sessions, 'touch').mockImplementation(outage);
      // Past the touch interval (60 s), well inside the idle timeout.
      env.clock.advance(2 * 60_000);
    },
  };

  function fail(failure: Failure): void {
    state.failing = failure;
    breaks[failure]?.();
  }

  return { ...env, fail, logged };
}

describe('A191: a broken store or a throwing hook read as signed in, through Next.js', () => {
  for (const failure of FAILURES) {
    it(`reads as signed out or internal, never signed in, when ${failure} throws`, async () => {
      const { auth, next, fail, logged } = app();
      const issued = await issue(auth);
      const userId = issued.session.userId;
      const ran: string[] = [];

      const required = next.route((_request, ctx) => {
        ran.push('route');

        return Response.json({ user: ctx.signedIn.user.id });
      });

      const optional = next.route(
        (_request, ctx) => {
          ran.push('optional route');

          return Response.json({ user: ctx.signedIn?.user.id ?? null });
        },
        { session: 'optional' },
      );

      const change = next.action(async (ctx, _form: FormData) => {
        ran.push('action');

        return { ok: true as const, user: ctx.signedIn.user.id };
      });

      const browser = new Browser();

      browser.hold(issued);

      // Signed in while everything answers; this GET also hands out the CSRF cookie.
      expect(await (await browser.fetch(optional)).json()).toEqual({ user: userId });
      expect((await browser.render(() => next.requireSession())).ok).toBe(true);
      expect(await browser.act(change, [browser.form()] as const)).toMatchObject({ user: userId });

      ran.length = 0;
      fail(failure);

      expect(await browser.render(() => next.requireSession())).toEqual({
        ok: false,
        code: 'internal',
      });

      expect(await browser.render(() => next.getSession())).toBeNull();

      for (const handler of [required, optional]) {
        const response = await browser.fetch(handler);

        expect(response.status).toBe(500);
        expect(await response.json()).toEqual({ error: { code: 'internal' } });
      }

      expect(await browser.act(change, [browser.form()] as const)).toEqual({
        ok: false,
        code: 'internal',
      });

      expect(ran).toEqual([]);
      expect(logged).not.toEqual([]);
      // `inspect` shows a logged Error's message, stack and cause, which JSON drops.
      expect(inspect(logged, { depth: null })).not.toContain('10.0.0.5');
    });
  }
});
