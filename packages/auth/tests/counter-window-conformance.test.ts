import { describe, expect, it } from 'vitest';

import { counterStoreConformance } from '../src/testing';
import type { CounterStore, CounterWindow } from '../src/ports/stores';

// The window-end case must tell a store that moves the end on a hit from one
// whose calls are merely slow, whatever the speed of its first call. These
// stores run on the real clock, so the case measures real call time.

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** A real-clock counter. `slide` re-arms the window on every hit (the bug); `firstDelay` slows the first call only. */
function counter(options: {
  slide: boolean;
  firstDelay: number;
  rearmOnDecrement?: boolean;
  adaptive?: boolean;
}): CounterStore {
  const rows = new Map<string, { count: number; end: number }>();
  let calls = 0;
  let firstAnswered = 0;
  let secondStarted = 0;
  const perKey = new Map<string, number>();

  const answer = (key: string, windowMs: number): CounterWindow => {
    const row = rows.get(key) ?? { count: 0, end: Date.now() + windowMs };

    row.count += 1;

    if (options.slide) row.end = Date.now() + windowMs;

    rows.set(key, row);

    return { count: row.count, resetAt: row.end };
  };

  return {
    async increment(key, windowMs) {
      const started = performance.now();
      const nth = (perKey.get(key) ?? 0) + 1;

      perKey.set(key, nth);
      calls += 1;

      if (calls === 1) await sleep(options.firstDelay);
      if (nth === 2) secondStarted = started;

      const result = answer(key, windowMs);

      // Adversarial: answer the third hit just under the bound the case allows
      // (the gap less 3 ms), spinning on the real clock so the timing is exact.
      if (options.adaptive && nth === 3) {
        const target = secondStarted - firstAnswered - 3.1;

        while (performance.now() - started < target) {
          // spin
        }
      }

      if (nth === 1) firstAnswered = performance.now();

      return result;
    },
    get(key) {
      const row = rows.get(key);

      return Promise.resolve(row ? { count: row.count, resetAt: row.end } : null);
    },
    set: () => Promise.resolve(),
    decrement(key) {
      const row = rows.get(key);

      if (row && options.rearmOnDecrement) row.end = Date.now() + 60_000;
      if (row && row.count > 0) row.count -= 1;

      return Promise.resolve();
    },
    reset: () => Promise.resolve(),
  };
}

const named = (store: CounterStore, name: string) => {
  const found = counterStoreConformance(store).find((c) => c.name.startsWith(name));

  if (!found) throw new Error(`no case ${name}`);

  return found;
};

describe('counter window-end conformance cases', () => {
  for (const firstDelay of [0, 250, 400]) {
    it(`fail a sliding window with a first call of ${firstDelay} ms`, async () => {
      const store = counter({ slide: true, firstDelay });

      await expect(named(store, 'counts hits').run()).rejects.toThrow();
    }, 20_000);

    it(`pass a fixed window with a first call of ${firstDelay} ms`, async () => {
      const store = counter({ slide: false, firstDelay });

      await expect(named(store, 'counts hits').run()).resolves.toBeUndefined();
    }, 20_000);
  }

  // The case cannot judge such a run (its bound is within 3 ms of the gap), so
  // it measures again with growing waits and then fails instead of passing.
  it('fail a sliding window that times its last call just under the bound', async () => {
    const store = counter({ slide: true, firstDelay: 0, adaptive: true });

    await expect(named(store, 'counts hits').run()).rejects.toThrow();
  }, 60_000);

  it('fail a decrement that re-arms the window', async () => {
    const store = counter({ slide: false, firstDelay: 0, rearmOnDecrement: true });

    await expect(named(store, 'decrement takes one back').run()).rejects.toThrow();
  });

  it('pass a decrement that keeps the window', async () => {
    const store = counter({ slide: false, firstDelay: 0 });

    await expect(named(store, 'decrement takes one back').run()).resolves.toBeUndefined();
  });
});
