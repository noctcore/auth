/**
 * The mint fence through `createAuth`: a sign-in that read the account before
 * `auth.accounts.disable` landed and mints after it gets no live session.
 * Two parts of the core hold it:
 *
 * - the mint runs on an epoch read before the last read of the disabled
 *   state, so a disable that lands after that read is fenced by the mint.
 *   `flows/login.ts` and `issueSession` in `core/auth-core.ts` each pin such
 *   an epoch and back each other up: the first case fails when the mint no
 *   longer runs on one (both pins removed, or the mint ignores the epoch),
 *   not when only one of the two pins is removed;
 * - the disabled state is read again after admission (`issueSession`), so a
 *   disable whose state is written but whose epoch is not yet moved is seen.
 *   The second case fails when that re-check is removed.
 *
 * The user store conformance suite proves a store reads its own writes at
 * once; this is the proof that the core reads in that order.
 */
import { describe, expect, it } from 'vitest';

import { countingHasher, EMAIL, meta, PASSWORD, registered } from '../attacks/support';

/** A promise and the function that settles it. */
function gate() {
  let open = () => undefined as void;
  const opened = new Promise<void>((resolve) => (open = resolve));

  return { opened, open };
}

async function userIdOf(t: Awaited<ReturnType<typeof registered>>): Promise<string> {
  return (await t.stores.users.findCredentialByEmail(EMAIL as never))?.id ?? '';
}

/** An app whose password verify, once armed, reports it was reached and waits. */
function pausedAtVerify() {
  const { hasher } = countingHasher();
  const reached = gate();
  const proceed = gate();

  const options = {
    password: {
      breachCheck: false as const,
      hasher: {
        ...hasher,
        verify: async (hash: string, password: string) => {
          const ok = await hasher.verify(hash, password);

          reached.open();
          await proceed.opened;

          return ok;
        },
      },
    },
  };

  return { options, reached, proceed };
}

describe('the disabled-account mint fence, through createAuth', () => {
  it('a sign-in that read the state before the disable and mints after it gets no live session', async () => {
    const paused = pausedAtVerify();
    const t = await registered(paused.options);
    const userId = await userIdOf(t);
    const findDisabled = t.stores.users.findDisabled?.bind(t.stores.users);
    const readLast = gate();
    const disabled = gate();
    let readsAfterVerify = -1;

    // After the password verify the core reads the state twice: on admission
    // and again right before the mint. The second read answers "not
    // disabled", then the disable lands before the sign-in goes on to mint.
    t.stores.users.findDisabled = async (id) => {
      const state = await findDisabled?.(id);

      if (readsAfterVerify < 0) return state ?? null;

      readsAfterVerify += 1;

      if (readsAfterVerify < 2) return state ?? null;

      readsAfterVerify = -1;
      readLast.open();
      await disabled.opened;

      return state ?? null;
    };

    const login = t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    await paused.reached.opened;
    readsAfterVerify = 0;
    paused.proceed.open();
    await Promise.race([readLast.opened, login.then(() => undefined)]);
    await t.auth.accounts.disable({ userId, reason: 'fraud_hold' });
    disabled.open();

    const answer = await login;
    const token = answer.ok && answer.value.kind === 'session' ? answer.value.session.token : '';
    const epoch = await t.stores.sessions.getEpoch(userId);

    // Before any validation: a validation of a leftover session would end it
    // on the disabled state and hide that the mint let it through.
    for (const stored of await t.stores.sessions.listByUser(userId))
      expect(stored.epoch).toBeLessThan(epoch);

    expect(await t.sessionOf(token)).toBeNull();
  });

  it('a sign-in that meets a disable between its two reads, state written and epoch not moved, is refused', async () => {
    const paused = pausedAtVerify();
    const t = await registered(paused.options);
    const userId = await userIdOf(t);
    const findDisabled = t.stores.users.findDisabled?.bind(t.stores.users);
    const disableAccount = t.stores.users.disableAccount?.bind(t.stores.users);
    const atRecheck = gate();
    const stateWritten = gate();
    const epochMoves = gate();
    let readsAfterVerify = -1;

    // The read right before the mint waits until the disable has written the
    // state, then reads it: the state says disabled while the epoch has not
    // moved yet, so only that read can refuse the sign-in.
    t.stores.users.findDisabled = async (id) => {
      if (readsAfterVerify < 0) return (await findDisabled?.(id)) ?? null;

      readsAfterVerify += 1;

      if (readsAfterVerify === 2) {
        readsAfterVerify = -1;
        atRecheck.open();
        await stateWritten.opened;
      }

      return (await findDisabled?.(id)) ?? null;
    };

    // `disable` writes the state, then moves the epoch: hold it in between.
    t.stores.users.disableAccount = async (...args) => {
      const result = await disableAccount?.(...args);

      stateWritten.open();
      await epochMoves.opened;

      return result as never;
    };

    const login = t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    await paused.reached.opened;
    readsAfterVerify = 0;
    paused.proceed.open();
    // Settles early too when the core never makes that read, so a removed read fails on the assertions below.
    await Promise.race([atRecheck.opened, login.then(() => undefined)]);

    const disabling = t.auth.accounts.disable({ userId, reason: 'fraud_hold' });
    const answer = await login;

    // Before any validation, which would end a leftover session on its own.
    expect(await t.stores.sessions.listByUser(userId)).toEqual([]);
    expect(answer.ok).toBe(false);

    epochMoves.open();
    await disabling;
  });

  it('a user the disable never touched still signs in through the same paused path', async () => {
    const paused = pausedAtVerify();
    const t = await registered(paused.options);
    const login = t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() });

    await paused.reached.opened;
    paused.proceed.open();

    const answer = await login;
    const token = answer.ok && answer.value.kind === 'session' ? answer.value.session.token : '';

    expect(answer.ok).toBe(true);
    expect(await t.sessionOf(token)).not.toBeNull();
  });
});
