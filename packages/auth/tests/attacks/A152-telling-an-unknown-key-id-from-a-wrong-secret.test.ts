// A152: telling an unknown API key id from a known id with a wrong secret.
//
// Key ids are public (they are in the prefix, in lists, in logs). If an unknown
// id answers differently, or faster, than a known id with a wrong secret, an
// attacker learns which ids exist and can aim at them; if the comparison stops
// at the first wrong byte, the time leaks the stored hash.
//
// Stopped by: plugins/api-keys/verify.ts (both arms read the store once by id,
//   hash the presented secret, compare in constant time against the stored hash
//   or a dummy digest, hit the same two failure windows, write one audit row of
//   the same type and reason, and answer the same failure; the owner is read
//   only after a match), crypto/hash.ts (`hexDigestsEqual`). Checked by counting
//   calls, not wall-clock time; tests/timing/benchmark.ts (`bun run
//   bench:timing`) measures the clock.
// Learn: API keys (/auth/learn/api-keys/)
import { describe, expect, it, vi } from 'vitest';

import * as hash from '../../src/crypto/hash';
import { apiKeyApp } from '../api-keys/setup';

describe('A152: telling an unknown API key id from a known id with a wrong secret', () => {
  it('answers the same, after the same store, counter, hash and audit calls', async () => {
    const t = apiKeyApp();
    const { token, key } = await t.key(await t.user());
    const wrongSecret = `acme_${key.id}_${'0'.repeat(64)}`;
    const unknownId = `acme_${'f'.repeat(24)}_${token.split('_')[2] ?? ''}`;
    const calls: string[] = [];

    const wrap = (name: string, target: object) => {
      const record = target as Record<string, unknown>;

      for (const method of Object.getOwnPropertyNames(Object.getPrototypeOf(target))) {
        if (method === 'constructor' || typeof record[method] !== 'function') continue;

        const original = (record[method] as (...args: unknown[]) => unknown).bind(target);

        record[method] = (...args: unknown[]) => (
          calls.push(`${name}.${method}`),
          original(...args)
        );
      }
    };

    wrap('keys', t.store);
    wrap('users', t.stores.users);
    wrap('counters', t.stores.counters);

    const compare = vi.spyOn(hash, 'hexDigestsEqual');

    const trace = async (presented: string, ip: string) => {
      calls.length = 0;
      compare.mockClear();

      const before = t.audit.events.length;
      const result = await t.verify(presented, ip);
      const events = t.audit.events.slice(before).map(({ type, reason }) => ({ type, reason }));

      return { result, calls: [...calls], compares: compare.mock.calls.length, events };
    };

    const unknown = await trace(unknownId, '198.51.100.1');
    const wrong = await trace(wrongSecret, '198.51.100.2');

    expect(unknown.result).toEqual({ ok: false, code: 'invalid_token', reason: 'invalid_api_key' });
    expect(wrong.result).toEqual(unknown.result);
    expect(wrong.calls).toEqual(unknown.calls);
    expect(unknown.calls).not.toContain('users.findById');
    expect(wrong.compares).toBe(1);
    expect(unknown.compares).toBe(1);
    expect(wrong.events).toEqual(unknown.events);

    // Server-side, the audit row still says which it was.
    expect(t.audit.events.slice(-2).map((e) => e.data?.['cause'])).toEqual([
      'unknown_key',
      'wrong_secret',
    ]);
  });
});
