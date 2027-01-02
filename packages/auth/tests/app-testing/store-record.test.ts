// A memory store writes the record of the testing entry point when one is
// made, not only the entry point when it is imported: a bundler that drops
// the entry point's top-level call (the package is `sideEffects: false`)
// still leaves a process that `createAuth` refuses. This file imports the
// store's own module, never the entry point, so the record starts unwritten.
import { describe, expect, it } from 'vitest';

import { createAuth } from '../../src';
import { testHelpersLoaded } from '../../src/shared/test-helpers';
import { MemoryUserStore } from '../../src/testing/memory/user-store';

describe('a memory store made without the entry point', () => {
  it('writes the record, and createAuth refuses the process without the flag', () => {
    expect(testHelpersLoaded()).toBe(false);

    const users = new MemoryUserStore();

    expect(testHelpersLoaded()).toBe(true);

    expect(() =>
      createAuth({
        stores: { users } as never,
        password: { hasher: {} as never },
        secret: 'a-secret-that-is-at-least-32-bytes-long!',
        urls: { resetPassword: (token: string) => `https://app.example/reset#${token}` },
        mailer: { send: () => Promise.resolve() },
      }),
    ).toThrow(/@noctcore\/auth\/testing is loaded in this process/u);
  });
});
