/**
 * CounterStore conformance: atomic increments and every counter key expiring.
 *
 * Guide: Build, "Writing a store adapter".
 */
import assert from 'node:assert/strict';
import { systemClock } from '../../ports/clock';
import type { CounterStore, CounterWindow } from '../../ports/stores';
import { LOCKOUT_EXPIRES_AT } from '../../shared/duration';
import {
  advance,
  times,
  uniqueId,
  type ConformanceCase,
  type ConformanceContext,
} from '../harness';

export function counterStoreConformance(
  store: CounterStore,
  context: ConformanceContext = {},
): ConformanceCase[] {
  const wait = advance(context);
  const real = context.advanceTime === undefined;

  interface Timed {
    readonly window: CounterWindow;
    readonly took: number;
  }

  /** One call and how long it really took (0 on a fake clock, where calls cost no time). */
  const timed = async (call: () => Promise<CounterWindow>): Promise<Timed> => {
    const started = performance.now();
    const window = await call();

    return { window, took: real ? performance.now() - started : 0 };
  };

  /**
   * Asserts the window end stays put across `mutate`. A store answers resetAt
   * as its clock at the answer plus the time the backend says is left, so two
   * answers for one window differ by call time only. A store that moves the
   * end on a hit (a sliding window) differs by at least the gap between the
   * first answer and the start of `mutate`, less 2 ms of truncation. The bound
   * is the slower of the two answered calls plus 3 ms (the truncation and 1 ms
   * of clock jitter), and a run is judged only while the bound plus those 3 ms
   * stays below the gap. Otherwise
   * the calls were too slow to tell the two apart, so it waits longer and
   * measures again, and fails after a few attempts: a too-slow run never
   * passes unchecked. `mutate` does the later calls and returns the last
   * answer, timed.
   */
  const assertEndStays = async (
    message: string,
    mutate: (key: string) => Promise<Timed>,
  ): Promise<void> => {
    let gapMs = 200;

    for (let attempt = 0; attempt < 5; attempt += 1) {
      const key = uniqueId('counter');
      const first = await timed(() => store.increment(key, 60_000));

      assert.equal(first.window.count, 1);

      const answered = performance.now();

      await wait(gapMs);

      const begun = performance.now();
      const last = await mutate(key);
      const gap = real ? begun - answered : gapMs;
      // Whole-ms truncation of each answer (2 ms) plus 1 ms for clock jitter.
      const slack = Math.max(first.took, last.took) + 3;

      if (slack + 3 < gap) {
        assert.ok(Math.abs(last.window.resetAt - first.window.resetAt) <= slack, message);

        return;
      }

      gapMs = Math.max(200, 2 * slack + 50);
    }

    assert.fail(`${message}: calls were too slow to tell a moving window end from call time`);
  };

  return [
    {
      name: 'counts hits and never extends the window',
      async run() {
        let lastKey = '';

        await assertEndStays('the window end must not move', async (key) => {
          lastKey = key;
          assert.equal((await store.increment(key, 60_000)).count, 2);

          const third = await timed(() => store.increment(key, 60_000));

          assert.equal(third.window.count, 3);

          return third;
        });

        const key = lastKey;

        assert.equal((await store.get(key))?.count, 3);
      },
    },
    {
      name: 'every key expires with its window',
      async run() {
        const key = uniqueId('counter');

        await store.increment(key, 1000);
        await store.increment(key, 1000);
        await wait(1500);
        assert.equal(await store.get(key), null);
        assert.equal((await store.increment(key, 1000)).count, 1);
      },
    },
    {
      name: 'concurrent increments each see a distinct count',
      async run() {
        const key = uniqueId('counter');

        const counts = (await times(50, () => store.increment(key, 60_000)))
          .map((w) => w.count)
          .sort((a, b) => a - b);

        assert.deepEqual(
          counts,
          Array.from({ length: 50 }, (_, i) => i + 1),
        );
      },
    },
    {
      name: 'decrement takes one back, keeps the TTL, never goes below 0 and never creates a key',
      async run() {
        let lastKey = '';

        await assertEndStays('decrement must not move the window end', async (key) => {
          lastKey = key;
          await store.increment(key, 60_000);
          await store.increment(key, 60_000);
          await store.decrement(key);

          const after = await timed(
            async () => (await store.get(key)) ?? { count: -1, resetAt: 0 },
          );

          assert.equal(after.window.count, 2);

          return after;
        });

        const key = lastKey;

        await times(10, () => store.decrement(key));
        assert.equal((await store.get(key))?.count, 0, 'never below 0');
        assert.equal((await store.increment(key, 60_000)).count, 1);
        const missing = uniqueId('never');

        await store.decrement(missing);
        assert.equal(await store.get(missing), null);
      },
    },
    {
      name: 'concurrent increments and decrements net out exactly',
      async run() {
        const key = uniqueId('counter');

        await times(20, () => store.increment(key, 60_000));

        await Promise.all([
          times(10, () => store.decrement(key)),
          times(10, () => store.increment(key, 60_000)),
        ]);

        assert.equal((await store.get(key))?.count, 20);
      },
    },
    {
      name: 'set overwrites the count and arms a fresh TTL',
      async run() {
        const key = uniqueId('counter');

        await store.increment(key, 1000);
        await store.set(key, 7, 60_000);
        const window = await store.get(key);

        assert.equal(window?.count, 7);

        assert.ok(
          (window?.resetAt ?? 0) - systemClock.now() > 30_000,
          'set must replace the old TTL',
        );

        assert.equal((await store.increment(key, 1000)).count, 8);
      },
    },
    {
      // The opt-in permanent lockout tier stores its marker this way.
      name: 'set holds a counter with the far-future lockout expiry',
      async run() {
        const key = uniqueId('counter');

        await store.set(key, 1, LOCKOUT_EXPIRES_AT - systemClock.now());
        const window = await store.get(key);

        assert.equal(window?.count, 1);

        assert.ok(
          Math.abs((window?.resetAt ?? 0) - LOCKOUT_EXPIRES_AT) < 60_000,
          'the expiry must be kept, not clamped or overflowed',
        );

        await store.reset(key);
        assert.equal(await store.get(key), null);
      },
    },
    {
      name: 'reset removes the counter',
      async run() {
        const key = uniqueId('counter');

        await store.increment(key, 60_000);
        await store.reset(key);
        assert.equal(await store.get(key), null);
        assert.equal(await store.get(uniqueId('never')), null);
      },
    },
  ];
}
