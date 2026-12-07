// One-time token corners the broader token tests leave open: a code that hits its
// attempt cap while another request is counting, and the store call extendLink makes.
import { describe, expect, it, vi } from 'vitest';

import { cryptoRandom } from '../../src/crypto/random';
import type { TokenStore } from '../../src/ports/stores';
import { manualClock, MemoryTokenStore } from '../../src/testing';
import { OneTimeTokens } from '../../src/tokens/one-time-tokens';

const secret = new TextEncoder().encode('server-secret-server-secret-0000');

describe('a code that reaches its cap while this request is counting', () => {
  it('is exhausted, although the read still showed attempts to spare', async () => {
    const clock = manualClock();
    const store = new MemoryTokenStore();
    const tokens = new OneTimeTokens(store, clock, cryptoRandom, secret);
    const { code } = await tokens.issueCode('verify', 'u1', 60_000, 6);

    let fired = false;

    // After this request has read the code (no attempts yet), others spend every attempt.
    const racing = new OneTimeTokens(
      new Proxy(store, {
        get(target, name, receiver) {
          const value: unknown = Reflect.get(target, name, receiver);

          if (typeof value !== 'function') return value;

          const call = value as (...args: unknown[]) => unknown;

          if (name !== 'findByUser') return call.bind(target);

          return async (...args: unknown[]) => {
            const found = await call.apply(target, args);

            if (!fired) {
              fired = true;

              for (let i = 0; i < 3; i++) await store.incrementAttempts('verify', 'u1', 3);
            }

            return found;
          };
        },
      }) as TokenStore,
      clock,
      cryptoRandom,
      secret,
    );

    expect(await racing.redeemCode('verify', 'u1', code, 3)).toEqual({
      status: 'exhausted',
      namedUserId: 'u1',
    });
  });
});

describe('extendLink', () => {
  it('moves the expiry with the store call made for it, not by taking the link and putting it back', async () => {
    const clock = manualClock();
    const store = new MemoryTokenStore();
    const tokens = new OneTimeTokens(store, clock, cryptoRandom, secret);
    const { token, expiresAt } = await tokens.issueLink('email-revert', 'u1', 60_000);

    const extend = vi.spyOn(store, 'extendExpiry');
    const consume = vi.spyOn(store, 'consume');
    const put = vi.spyOn(store, 'put');

    await tokens.extendLink('email-revert', token, expiresAt + 1000);

    expect(extend).toHaveBeenCalledTimes(1);
    expect(consume).not.toHaveBeenCalled();
    expect(put).not.toHaveBeenCalled();
    expect((await store.findByUser('email-revert', 'u1'))?.expiresAt).toBe(expiresAt + 1000);
  });
});

describe('extendLink at the moment a link expires', () => {
  it('leaves a link whose expiry is exactly now where it is', async () => {
    const clock = manualClock();
    const store = new MemoryTokenStore();
    const tokens = new OneTimeTokens(store, clock, cryptoRandom, secret);
    const { token, expiresAt } = await tokens.issueLink('email-revert', 'u1', 60_000);
    const extend = vi.spyOn(store, 'extendExpiry');

    clock.advance(60_000);
    await tokens.extendLink('email-revert', token, expiresAt + 1000);

    expect(extend).not.toHaveBeenCalled();
  });
});

describe('issueLinkToHash', () => {
  it('answers the expiry it stored', async () => {
    const clock = manualClock();
    const store = new MemoryTokenStore();
    const tokens = new OneTimeTokens(store, clock, cryptoRandom, secret);
    const issued = await tokens.issueLinkToHash('invite', 'u1', 5_000, 'a'.repeat(64));

    expect(issued).toEqual({ expiresAt: clock.now() + 5_000 });
  });
});

describe('extendLink, links it does not touch', () => {
  it('does not write a link to the expiry it already has', async () => {
    const clock = manualClock();
    const store = new MemoryTokenStore();
    const tokens = new OneTimeTokens(store, clock, cryptoRandom, secret);
    const { token, expiresAt } = await tokens.issueLink('email-revert', 'u1', 60_000);
    const extend = vi.spyOn(store, 'extendExpiry');

    await tokens.extendLink('email-revert', token, expiresAt);

    expect(extend).not.toHaveBeenCalled();
  });

  it('does not look up a value that is not a token', async () => {
    const clock = manualClock();
    const store = new MemoryTokenStore();
    const tokens = new OneTimeTokens(store, clock, cryptoRandom, secret);
    const find = vi.spyOn(store, 'find');

    await tokens.extendLink('email-revert', 'not-a-token', clock.now() + 1000);
    await tokens.extendLink('email-revert', 12_345, clock.now() + 1000);

    expect(find).not.toHaveBeenCalled();
  });
});
