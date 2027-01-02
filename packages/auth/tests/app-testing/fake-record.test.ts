// A fake writes the record of the testing entry point when one is made, as
// the memory stores do (store-record.test.ts): this file imports the fakes'
// own module, never the entry point, so the record starts unwritten.
import { describe, expect, it } from 'vitest';

import { testHelpersLoaded } from '../../src/shared/test-helpers';
import { plainHasher } from '../../src/testing/fakes';

describe('a fake made without the entry point', () => {
  it('writes the record', () => {
    expect(testHelpersLoaded()).toBe(false);

    plainHasher();

    expect(testHelpersLoaded()).toBe(true);
  });
});
