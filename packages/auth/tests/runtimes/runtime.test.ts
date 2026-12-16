import { describe, expect, it } from 'vitest';

import { detectRuntime } from './runtime';
import { pbkdf2Verifier } from '../../src/legacy-hashes';
import { PBKDF2_ABOVE_100K } from '../legacy-hashes/vectors';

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

  // Web Crypto PBKDF2 above 100,000 iterations: Node, Bun, Deno and workerd
  // (this suite's, with no isolate limits) compute it natively. Cloudflare's
  // deployed Workers refuse it, and the verifier then refuses the hash rather
  // than run the count in JavaScript; that limit is not visible here.
  it('verifies a PBKDF2 hash above 100,000 iterations through native Web Crypto', async () => {
    const verifier = pbkdf2Verifier();

    expect(await verifier.verify(PBKDF2_ABOVE_100K.hash, PBKDF2_ABOVE_100K.password)).toBe(true);
    expect(await verifier.verify(PBKDF2_ABOVE_100K.hash, 'a wrong password')).toBe(false);
  });
});
