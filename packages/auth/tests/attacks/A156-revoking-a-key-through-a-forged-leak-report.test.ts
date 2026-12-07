// A156: revoking someone's API key through a forged leak report.
//
// A secret scanner reports keys it finds in public, and the app revokes them.
// Key ids are public (they are in key lists, audit rows and the key's own
// start), so an attacker can publish `acme_<victim's key id>_<any secret>` in a
// repository and let the scanner report it. If the alert endpoint revokes by
// the id alone, the attacker switches off a victim's production key at will.
//
// Stopped by: plugins/api-keys/manage.ts (`revokeLeaked` revokes only when the
//   whole key, id and secret, is a stored key; the secret is compared in
//   constant time), plugins/api-keys/runtime.ts (`secretMatches`).
// Learn: API keys (/auth/learn/api-keys/)
import { describe, expect, it } from 'vitest';

import { apiKeyApp, meta, PREFIX } from '../api-keys/setup';

describe("A156: revoking someone's API key through a forged leak report", () => {
  it('revokes nothing for a known key id with a made-up secret', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const { token, key } = await t.key(owner);
    const forged = `${PREFIX}_${key.id}_${'0'.repeat(64)}`;

    expect(await t.auth.apiKeys.revokeLeaked({ token: forged, meta: meta() })).toEqual({
      revoked: false,
    });

    expect(await t.verify(token)).toMatchObject({ ok: true });
  });

  it('revokes nothing for junk, another prefix or a non-string', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const { token } = await t.key(owner);
    const reports: unknown[] = [token.replace(PREFIX, 'other'), `${token}x`, '', 42, null];

    for (const report of reports)
      expect(await t.auth.apiKeys.revokeLeaked({ token: report as string })).toEqual({
        revoked: false,
      });

    expect(await t.verify(token)).toMatchObject({ ok: true });
  });

  it('revokes the reported key once, when the whole key matches, and says why', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const leaked = await t.key(owner);
    const kept = await t.key(owner);

    expect(
      await t.auth.apiKeys.revokeLeaked({ token: ` ${leaked.token}\n`, meta: meta() }),
    ).toEqual({
      revoked: true,
    });

    expect(t.audit.events.at(-1)).toMatchObject({
      type: 'api_key.revoked',
      userId: owner.userId,
      reason: 'leaked',
      data: { key: leaked.key.id, count: 1 },
    });

    expect(await t.auth.apiKeys.revokeLeaked({ token: leaked.token })).toEqual({ revoked: false });
    expect(await t.verify(leaked.token)).toMatchObject({ ok: false, code: 'invalid_token' });
    expect(await t.verify(kept.token)).toMatchObject({ ok: true });
  });

  it('answers false when the key was revoked between the read and the delete', async () => {
    const t = apiKeyApp();
    const owner = await t.user();
    const { token } = await t.key(owner);
    const revoke = t.store.revoke.bind(t.store);

    t.store.revoke = async (userId, id) => {
      await revoke(userId, id);

      return revoke(userId, id);
    };

    expect(await t.auth.apiKeys.revokeLeaked({ token })).toEqual({ revoked: false });
  });
});
