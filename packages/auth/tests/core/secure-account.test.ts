// The `secureAccount` seam: around the revocations through which the owner
// takes an account back or locks it down, before and after the sessions go,
// failing the flow when a hook fails.
import { describe, expect, it, vi } from 'vitest';

import type { SecuringReason } from '../../src';
import { PURPOSE } from '../../src/flows/settings';
import { meta, PASSWORD, NEW_PASSWORD, setup } from '../flows/setup';

function recording() {
  const calls: string[] = [];

  return { calls, hook: ({ reason }: { reason: SecuringReason }) => void calls.push(reason) };
}

describe('secureAccount', () => {
  it('runs before and after the revocation of a password change', async () => {
    const { calls, hook } = recording();
    const onSessionsRevoked = vi.fn(() => void calls.push('revoked'));
    const t = setup({ hooks: { secureAccount: hook, onSessionsRevoked } });
    const { session } = await t.signedInUser();

    expect(
      await t.auth.changePassword({
        session,
        currentPassword: PASSWORD,
        newPassword: NEW_PASSWORD,
        meta: meta(),
      }),
    ).toMatchObject({ ok: true });

    expect(calls).toEqual(['password-change', 'revoked', 'password-change']);
  });

  it('does not run for other revocations', async () => {
    const { calls, hook } = recording();
    const t = setup({ hooks: { secureAccount: hook } });
    const { session } = await t.signedInUser();

    await t.auth.sessions.revokeOthers({ session, meta: meta() });

    expect(calls).toEqual([]);
  });

  it('still revokes, runs every hook and voids the tokens, then throws, when a hook fails', async () => {
    const error = vi.fn();
    const second = vi.fn();

    const t = setup({
      hooks: {
        secureAccount: [
          () => {
            throw new Error('store down');
          },
          second,
        ],
      },
      logger: { warn: () => undefined, error },
    });

    const { session, token } = await t.signedInUser();

    // A pending address change: its code is one of the tokens a sign-out everywhere voids.
    expect(
      await t.auth.requestEmailChange({ session, newEmail: 'grace@example.com', meta: meta() }),
    ).toMatchObject({ ok: true });

    expect(await t.stores.tokens.findByUser(PURPOSE.emailChange, session.userId)).not.toBeNull();

    await expect(t.auth.sessions.revokeAll({ session, meta: meta() })).rejects.toThrow(
      'store down',
    );

    expect(await t.sessionOf(token)).toBeNull();
    expect(await t.stores.tokens.findByUser(PURPOSE.emailChange, session.userId)).toBeNull();
    expect(second).toHaveBeenCalledTimes(2);

    expect(error).toHaveBeenCalledWith(
      'A secureAccount hook failed; the flow fails once sessions are revoked',
      expect.objectContaining({ reason: 'revoke-all' }),
    );
  });
});
