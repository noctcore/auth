// A227: a session, link or sign-in surviving a deletion that failed halfway.
//
// An erasure touches several stores, and any of them can fail between two
// steps: the session store while it ends the sessions, the token store, a
// plugin's store, the user row itself. If the steps ran in the wrong order,
// or the first failure stopped the rest, the attacker the deletion was meant
// to lock out would keep a working session, a reset link mailed before, or
// the password, for as long as nobody retried, and the account would sit
// half erased.
//
// Stopped by: flows/account-deletion.ts (the disabled state is written
//   first, so every later read refuses the account whichever step fails;
//   the sessions, tokens and plugin steps all run and a failure is named
//   in `AccountStepError`; the user row goes last and only when every
//   earlier step succeeded, so a repeat finds the account and finishes),
//   flows/session-validation.ts, flows/login.ts and flows/password-reset.ts
//   (each reads the disabled state).
// Learn: Erasure and audit trails (/auth/learn/erasure-and-audit-trails/)
import { describe, expect, it } from 'vitest';

import { AccountStepError } from '../../src';
import { EMAIL, meta, NEW_PASSWORD, PASSWORD, setup, tokenOf } from './support';

const ACTOR = 'support-7';

type App = ReturnType<typeof setup>;

/** Breaks one store method until `heal` is called; answers what heals it. */
function breakStore(t: App, step: 'sessions' | 'tokens' | 'hooks' | 'user') {
  const down = () => Promise.reject(new Error(`${step} store down`));

  switch (step) {
    case 'sessions': {
      const bumpEpoch = t.stores.sessions.bumpEpoch.bind(t.stores.sessions);

      t.stores.sessions.bumpEpoch = down;

      return () => (t.stores.sessions.bumpEpoch = bumpEpoch);
    }

    case 'tokens': {
      const deleteByUser = t.stores.tokens.deleteByUser.bind(t.stores.tokens);

      t.stores.tokens.deleteByUser = down;

      return () => (t.stores.tokens.deleteByUser = deleteByUser);
    }

    case 'user': {
      const deleteUser = t.stores.users.deleteUser?.bind(t.stores.users);

      t.stores.users.deleteUser = down;

      return () => (t.stores.users.deleteUser = deleteUser);
    }

    case 'hooks':
      return () => undefined;
  }
}

describe('A227: a session, link or sign-in surviving a deletion that failed halfway', () => {
  for (const step of ['sessions', 'tokens', 'hooks', 'user'] as const) {
    it(`a failure in the ${step} step leaves no way in, and a repeat finishes`, async () => {
      let hookDown = step === 'hooks';

      const t = setup({
        urls: { resetPassword: (token) => `https://app.example/reset#${token}` },
        hooks: {
          onAccountDeleted: () => {
            if (hookDown) throw new Error('app store down');
          },
        },
      });

      const { token, session } = await t.signedInUser(EMAIL);
      const userId = session.userId;

      await t.auth.requestPasswordReset({ email: EMAIL, meta: meta() });
      await t.auth.flush();

      const link = tokenOf(t.mailer.last('password-reset')?.url);
      const heal = breakStore(t, step);

      const failed = await t.auth.accounts
        .delete({ userId, actor: ACTOR, meta: meta() })
        .catch((error: unknown) => error);

      expect(failed).toBeInstanceOf(AccountStepError);
      expect((failed as AccountStepError).failedSteps).toContain(step);
      expect(t.audit.types()).not.toContain('account.deleted');

      // The account is still there, and nothing it held lets anyone in.
      expect(await t.stores.users.findById(userId)).not.toBeNull();
      expect(await t.sessionOf(token)).toBeNull();

      expect((await t.auth.login({ email: EMAIL, password: PASSWORD, meta: meta() })).ok).toBe(
        false,
      );

      expect(
        await t.auth.resetPassword({ token: link, password: NEW_PASSWORD, meta: meta() }),
      ).toMatchObject({ ok: false });

      heal();
      hookDown = false;

      expect(await t.auth.accounts.delete({ userId, actor: ACTOR, meta: meta() })).toEqual({
        result: 'deleted',
      });

      expect(await t.stores.users.findById(userId)).toBeNull();
      expect(t.audit.types()).toContain('account.deleted');
    });
  }
});
