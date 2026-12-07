// Pins the edges of the OAuth primitives: the return path length, the token
// lifetime, and the identity a provider may hand back.
import { describe, expect, it } from 'vitest';
import { exchangeCode } from '../../src/plugins/oauth';
import { createHttp } from '../../src/plugins/oauth/http';
import { checkedIdentity } from '../../src/plugins/oauth/provider';
import { safeReturnPath } from '../../src/plugins/oauth/return-to';

describe('return paths', () => {
  it('takes a path of 1024 characters and refuses 1025', () => {
    const path = (length: number) => `/${'a'.repeat(length - 1)}`;

    expect(safeReturnPath(path(1024), ['/'])).toBe(path(1024));
    expect(safeReturnPath(path(1025), ['/'])).toBeNull();
    expect(safeReturnPath(1024, ['/'])).toBeNull();
    expect(safeReturnPath(undefined, ['/'])).toBeNull();
  });
});

describe('token lifetime', () => {
  const NOW = 1_000_000;

  const lifetime = async (body: string) => {
    const http = createHttp({
      fetch: async () => new Response(body),
      timeoutMs: 1000,
      maxResponseBytes: 1000,
    });

    const result = await exchangeCode(http, {
      tokenEndpoint: 'https://idp.example/token',
      clientId: 'c',
      clientSecret: null,
      redirectUri: 'https://app.example/cb',
      code: 'x',
      codeVerifier: null,
      now: NOW,
    });

    return result.tokens.accessTokenExpiresAt;
  };

  it('counts a positive finite expires_in from now, and nothing else', async () => {
    const base = '"access_token":"at","token_type":"Bearer"';

    expect(await lifetime(`{${base},"expires_in":1}`)).toBe(NOW + 1000);
    expect(await lifetime(`{${base},"expires_in":1e999}`)).toBeNull();
    expect(await lifetime(`{${base},"expires_in":null}`)).toBeNull();
    expect(await lifetime(`{${base},"expires_in":true}`)).toBeNull();
    expect(await lifetime(`{${base}}`)).toBeNull();
  });
});

describe('the identity a provider hands back', () => {
  const tokens = { accessToken: 'at', refreshToken: null, accessTokenExpiresAt: null };
  const identity = (extra: Record<string, unknown> = {}) => ({ subject: 's', tokens, ...extra });

  it('keeps a subject of 255 characters and refuses 256, empty and non-strings', () => {
    expect(checkedIdentity(identity({ subject: 's'.repeat(255) }))?.subject).toBe('s'.repeat(255));
    expect(checkedIdentity(identity({ subject: 's'.repeat(256) }))).toBeNull();
    expect(checkedIdentity(identity({ subject: '' }))).toBeNull();
    expect(checkedIdentity(identity({ subject: 5 }))).toBeNull();
    expect(checkedIdentity(identity({ subject: undefined }))).toBeNull();
  });

  it('refuses something that is not an object, or has no usable tokens', () => {
    for (const value of [null, undefined, 'x', 5]) expect(checkedIdentity(value)).toBeNull();

    for (const bad of [
      null,
      undefined,
      'x',
      {},
      { ...tokens, accessToken: '' },
      { ...tokens, accessToken: 5 },
      { ...tokens, refreshToken: undefined },
      { ...tokens, refreshToken: 5 },
      { ...tokens, accessTokenExpiresAt: undefined },
      { ...tokens, accessTokenExpiresAt: Number.NaN },
      { ...tokens, accessTokenExpiresAt: '5' },
    ])
      expect(checkedIdentity(identity({ tokens: bad })), JSON.stringify(bad)).toBeNull();
  });

  it('keeps the tokens as given and reads the email and the verified flag strictly', () => {
    const full = {
      accessToken: 'at',
      refreshToken: 'rt',
      accessTokenExpiresAt: 5,
    };

    expect(
      checkedIdentity(identity({ tokens: full, email: 'a@example.com', emailVerified: true })),
    ).toEqual({ subject: 's', email: 'a@example.com', emailVerified: true, tokens: full });

    expect(checkedIdentity(identity({ email: 5, emailVerified: 'true' }))).toEqual({
      subject: 's',
      email: null,
      emailVerified: false,
      tokens,
    });
  });
});
