// A162: locking someone's API key out with its public id.
//
// A key id is public: it is in the key list, the audit trail and the key's own
// start. If a full per-key failure window refused every request for that id,
// anyone who learned it could send a few bad guesses every window and keep a
// production key switched off, from addresses that never touch the victim's own
// per-IP window.
//
// Stopped by: plugins/api-keys/verify.ts (the per-key window is read before the
//   compare, so a counter store outage still fails closed, but it only answers a
//   mismatch: the right secret goes through a full key window).
// Learn: API keys (/auth/learn/api-keys/)
import { describe, expect, it } from 'vitest';

import { apiKeyApp } from '../api-keys/setup';

const guess = (id: string, n: number) => `acme_${id}_${n.toString(16).padStart(64, '0')}`;

describe("A162: locking someone's API key out with its public id", () => {
  it('lets the right secret through a full key window', async () => {
    const t = apiKeyApp({ plugin: { perKey: { limit: 3, window: '15m' } } });
    const { token, key } = await t.key(await t.user());

    for (let i = 0; i < 10; i++) await t.verify(guess(key.id, i), `198.51.100.${i}`);

    expect(await t.verify(guess(key.id, 99), '198.51.100.99')).toMatchObject({
      code: 'rate_limited',
    });

    expect(await t.verify(token, '203.0.113.5')).toMatchObject({ ok: true });
  });

  it('stops counting misses on a full key window, and still counts the address', async () => {
    const t = apiKeyApp({
      plugin: { perKey: { limit: 2, window: '15m' }, perIp: { limit: 4, window: '5m' } },
    });

    const { token, key } = await t.key(await t.user());
    const ip = '198.51.100.20';

    for (let i = 0; i < 4; i++) await t.verify(guess(key.id, i), ip);

    expect(await t.verify(token, ip)).toMatchObject({
      code: 'rate_limited',
      reason: 'rate_limited:api-key-ip',
    });

    expect(await t.verify(token, '203.0.113.6')).toMatchObject({ ok: true });
  });
});
