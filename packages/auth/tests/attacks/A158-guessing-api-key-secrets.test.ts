// A158: guessing API key secrets: brute force on one key id, or a spray of
// ids from one address.
//
// A 256-bit secret cannot be guessed, but an endpoint that answers every guess
// at full speed is still a free oracle and a load generator, and one that lets
// a broken counter store wave requests through turns an outage into an open
// door.
//
// Stopped by: plugins/api-keys/verify.ts (failures are counted per client IP and
//   per key id, known or not, under `perIp` and `perKey`; a full window refuses
//   even the right secret; a counter store that fails throws, so nothing is let
//   through unchecked; successes spend nothing), throttle/throttle.ts (`peek`,
//   `hit`).
// Learn: API keys (/auth/learn/api-keys/)
import { describe, expect, it, vi } from 'vitest';

import { apiKeyApp } from '../api-keys/setup';

const guess = (id: string, n: number) => `acme_${id}_${n.toString(16).padStart(64, '0')}`;

describe('A158: guessing API key secrets', () => {
  it('locks one key id after perKey failures, from any address, even for the right secret', async () => {
    const t = apiKeyApp({ plugin: { perKey: { limit: 3, window: '15m' } } });
    const { token, key } = await t.key(await t.user());

    for (let i = 0; i < 3; i++)
      expect(await t.verify(guess(key.id, i), `198.51.100.${i}`)).toMatchObject({
        reason: 'invalid_api_key',
      });

    expect(await t.verify(token, '203.0.113.99')).toMatchObject({
      ok: false,
      code: 'rate_limited',
      reason: 'rate_limited:api-key-key',
    });

    expect(t.audit.events.filter((e) => e.reason === 'api-key-key')).toHaveLength(1);

    t.clock.advance(15 * 60_000);
    expect(await t.verify(token)).toMatchObject({ ok: true });
  });

  it('answers an unknown id the same way once its window is full', async () => {
    const t = apiKeyApp({ plugin: { perKey: { limit: 2, window: '15m' } } });
    const id = 'a'.repeat(24);

    await t.verify(guess(id, 1), '198.51.100.1');
    await t.verify(guess(id, 2), '198.51.100.2');

    expect(await t.verify(guess(id, 3), '198.51.100.3')).toMatchObject({
      code: 'rate_limited',
      reason: 'rate_limited:api-key-key',
    });
  });

  it('locks one address after perIp failures, across ids and junk', async () => {
    const t = apiKeyApp({ plugin: { perIp: { limit: 3, window: '5m' } } });
    const { token } = await t.key(await t.user());
    const ip = '198.51.100.7';

    await t.verify(guess('b'.repeat(24), 1), ip);
    await t.verify('not a key at all', ip);
    await t.verify(guess('c'.repeat(24), 1), ip);

    expect(await t.verify(token, ip)).toMatchObject({
      code: 'rate_limited',
      reason: 'rate_limited:api-key-ip',
    });

    expect(await t.verify(token, '198.51.100.8')).toMatchObject({ ok: true });
  });

  it('spends nothing on a success, so a busy script is never throttled', async () => {
    const t = apiKeyApp({ plugin: { perIp: { limit: 2, window: '5m' } } });
    const { token } = await t.key(await t.user());

    for (let i = 0; i < 10; i++) expect(await t.verify(token)).toMatchObject({ ok: true });
  });

  it('fails closed when the counter store fails', async () => {
    const t = apiKeyApp();
    const { token } = await t.key(await t.user());

    vi.spyOn(t.stores.counters, 'get').mockRejectedValue(new Error('counter store down'));
    await expect(t.verify(token)).rejects.toThrow('counter store down');

    vi.restoreAllMocks();
    vi.spyOn(t.stores.counters, 'increment').mockRejectedValue(new Error('counter store down'));
    await expect(t.verify(guess('d'.repeat(24), 1))).rejects.toThrow('counter store down');
  });
});
