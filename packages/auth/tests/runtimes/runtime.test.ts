import { describe, expect, it } from 'vitest';

import { detectRuntime } from './runtime';

// The runtime lane (`bun run test:runtimes:*`, the `runtimes` job in CI) sets
// AUTH_EXPECT_RUNTIME, so a lane that quietly fell back to Node fails here
// instead of reporting a green run for the wrong runtime. workerd cannot be
// told through the environment, so its own config is recognised by the host.
const expected = process.env['AUTH_EXPECT_RUNTIME'];

describe('the runtime the suite runs on', () => {
  it.skipIf(expected === undefined)('is the runtime the lane asked for', () => {
    expect(detectRuntime()).toBe(expected);
  });

  it('answers with the Web Crypto primitives the core relies on', async () => {
    const digest = await globalThis.crypto.subtle.digest('SHA-256', new Uint8Array([1, 2, 3]));
    const random = globalThis.crypto.getRandomValues(new Uint8Array(32));

    expect(digest.byteLength).toBe(32);
    expect(random).toHaveLength(32);
    expect(globalThis.crypto.randomUUID()).toMatch(/^[0-9a-f-]{36}$/u);
    expect(globalThis.structuredClone({ a: [1] })).toEqual({ a: [1] });
  });
});
