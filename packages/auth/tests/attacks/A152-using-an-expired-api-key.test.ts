// A152: using an API key past its expiry, or making one that never expires.
//
// Keys end up in CI settings, dotfiles and old laptops. One that never
// expires stays a working credential long after anyone remembers it exists,
// and one that is still honoured a moment past its expiry gives a leaked key a
// longer life than the owner chose.
//
// Stopped by: plugins/api-keys/create.ts (an expiry is required and capped by
//   `maxTtl`, a year by default; `'never'` only under `allowNonExpiring:
//   'keys-never-expire'`, which logs a warning at startup), plugins/api-keys/verify.ts
//   (a key at or past `expiresAt` is refused before the owner is read or the last
//   use written, and `requireScope` refuses a verified key kept past its expiry).
// Learn: API keys (/auth/learn/api-keys/)
import { describe, expect, it, vi } from 'vitest';

import { apiKeyApp, meta } from '../api-keys/setup';

describe('A152: using an API key past its expiry, or making one that never expires', () => {
  it('refuses a key from the moment it expires, and writes no last use', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const { token, key } = await t.key(owner, { expiresIn: '1h' });

    t.clock.advance(60 * 60_000 - 1);
    expect(await t.verify(token)).toMatchObject({ ok: true });

    const touch = vi.spyOn(t.store, 'touchLastUsed');

    t.clock.advance(1);

    expect(await t.verify(token)).toEqual({
      ok: false,
      code: 'invalid_token',
      reason: 'api_key_expired',
    });

    expect(touch).not.toHaveBeenCalled();
    expect(t.audit.events.at(-1)).toMatchObject({ type: 'api_key.refused', userId: owner.userId });
    expect(key.expiresAt?.getTime()).toBe(t.clock.now());
  });

  it('refuses a key with no expiry, or one past the cap', async () => {
    const t = apiKeyApp({ plugin: { maxTtl: '90d' } });
    const owner = await t.user();

    for (const expiresIn of ['never', '91d', undefined])
      expect(
        await t.auth.apiKeys.create({
          session: owner.session,
          name: 'CI',
          scopes: [],
          expiresIn: expiresIn as never,
          meta: meta(),
        }),
      ).toMatchObject({ ok: false, code: 'forbidden', reason: 'invalid_expiry' });
  });

  it('refuses a verified key kept past its expiry at requireScope', async () => {
    const t = apiKeyApp();
    const { token } = await t.key(await t.user(), { expiresIn: '1h' });
    const verified = await t.verify(token);

    if (!verified.ok) throw new Error('verify failed');

    expect(await t.auth.apiKeys.requireScope(verified.value, 'repo:read')).toEqual({
      ok: true,
      value: undefined,
    });

    t.clock.advance(60 * 60_000);

    expect(await t.auth.apiKeys.requireScope(verified.value, 'repo:read')).toEqual({
      ok: false,
      code: 'invalid_token',
      reason: 'api_key_expired',
    });
  });
});
