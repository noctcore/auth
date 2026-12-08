// A190: a broken store or a throwing hook read as signed in.
//
// The session store, the user's epoch, the activity write or an app hook
// throws while a request's session is checked: an outage, a timeout, a bug in
// the app's hook, or a store the attacker can overload. Code that catches the
// error and carries on with the session it already read (or with "no
// refusal") lets a request through on a session nothing finished checking: a
// revoked session (its epoch moved) or one a hook would refuse.
//
// `auth.validateRequest` lets the error out: it rejects, never answers with a
// session, so the adapter in front decides how to refuse (A191 to A193). It
// reads no counter store: a counter only enters a session check through an
// app hook that reads one, and then fails as that hook does.
//
// Stopped by: flows/session-validation.ts (`validateRequest` awaits the
//   lookup, every `onSessionValidate` hook and every `sessionStanding` hook
//   with no catch), session/session-manager.ts (`validate` awaits the
//   lookup, the epoch read and the touch with no catch), core/hooks.ts
//   (`firstRefusal` lets a hook's error out).
// Learn: Sessions and expiry (/auth/learn/sessions-and-expiry/)
import { afterEach, describe, expect, it, vi } from 'vitest';
import { meta, setup } from './support';

const OUTAGE = 'ECONNREFUSED redis://user:pw@10.0.0.5';

type Failure =
  | 'the session lookup'
  | 'the epoch read'
  | 'the activity write'
  | 'an onSessionValidate hook'
  | 'a sessionStanding hook'
  | 'a counter read in a hook';

const FAILURES: readonly Failure[] = [
  'the session lookup',
  'the epoch read',
  'the activity write',
  'an onSessionValidate hook',
  'a sessionStanding hook',
  'a counter read in a hook',
];

/** An app whose hooks pass, until a test says which part fails. */
function app() {
  const state: { failing: Failure | null } = { failing: null };
  const counted: string[] = [];

  const t = setup({
    hooks: {
      onSessionValidate: async ({ session }) => {
        if (state.failing === 'an onSessionValidate hook') throw new Error(OUTAGE);

        // A per-user request budget, kept in the counter store.
        await t.stores.counters.increment(`requests:${session.userId}`, 60_000);
        counted.push(session.userId);
      },
      sessionStanding: () => {
        if (state.failing === 'a sessionStanding hook') throw new Error(OUTAGE);
      },
    },
  });

  function fail(failure: Failure): void {
    state.failing = failure;

    const outage = () => Promise.reject(new Error(OUTAGE));

    if (failure === 'the session lookup')
      vi.spyOn(t.stores.sessions, 'get').mockImplementation(outage);
    if (failure === 'the epoch read')
      vi.spyOn(t.stores.sessions, 'getEpoch').mockImplementation(outage);

    if (failure === 'the activity write') {
      vi.spyOn(t.stores.sessions, 'touch').mockImplementation(outage);
      // Past the touch interval (60 s), well inside the idle timeout.
      t.clock.advance(2 * 60_000);
    }

    if (failure === 'a counter read in a hook')
      vi.spyOn(t.stores.counters, 'increment').mockImplementation(outage);
  }

  return { ...t, fail, counted };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('A190: a broken store or a throwing hook read as signed in', () => {
  for (const failure of FAILURES) {
    it(`rejects, never answering with a session, when ${failure} throws`, async () => {
      const t = app();
      const { token } = await t.signedInUser();

      // The same token validates while everything answers.
      expect((await t.auth.validateRequest({ token, meta: meta() })).ok).toBe(true);
      expect(t.counted).toHaveLength(1);

      t.fail(failure);

      await expect(t.auth.validateRequest({ token, meta: meta() })).rejects.toThrow(OUTAGE);
    });
  }

  it('reads no counter store itself: with no hook reading one, a counter outage changes nothing', async () => {
    const t = setup();
    const { token } = await t.signedInUser();
    const outage = () => Promise.reject(new Error(OUTAGE));

    const calls = (['increment', 'get', 'set', 'decrement', 'reset'] as const).map((method) =>
      vi.spyOn(t.stores.counters, method).mockImplementation(outage),
    );

    t.clock.advance(2 * 60_000);

    expect((await t.auth.validateRequest({ token, meta: meta() })).ok).toBe(true);
    expect(calls.flatMap((spy) => spy.mock.calls)).toEqual([]);
  });
});
