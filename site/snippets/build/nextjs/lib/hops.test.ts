import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readTrustedHops } from './hops.ts';

test('reads a whole number of proxies, 0 included', () => {
  assert.equal(readTrustedHops('0'), 0);
  assert.equal(readTrustedHops(' 2 '), 2);
});

test('turns unset, empty and malformed values into NaN, which createNextAuth refuses', () => {
  for (const raw of [undefined, '', '   ', 'one', '1.5', '-1', '0x1', '1e1', 'true'])
    assert.ok(Number.isNaN(readTrustedHops(raw)), String(raw));
});
