// Pins the limits of the OAuth plugin's options and of its HTTP client: the
// edges of each accepted range and the exact headers it sends.
import { afterEach, describe, expect, it, vi } from 'vitest';
import { MemoryProviderAccountStore } from '../../src/testing';
import { oauth, OAuthError, type OAuthProvider } from '../../src/plugins/oauth';
import { isAllowedUrlString } from '../../src/plugins/oauth/base-url';
import { createHttp } from '../../src/plugins/oauth/http';
import { resolveSettings } from '../../src/plugins/oauth/options';
import { OAUTH_STATE_PURPOSE } from '../../src/plugins/oauth';

afterEach(() => {
  vi.restoreAllMocks();
});

const REDIRECT = 'https://app.example/auth/callback/p';

function provider(extra: Record<string, unknown> = {}): OAuthProvider {
  return {
    id: 'p',
    redirectUri: REDIRECT,
    pkce: false,
    authorizationUrl: async () => new URL('https://p.example/authorize'),
    exchange: async () => {
      throw new Error('unused');
    },
    ...extra,
  } as unknown as OAuthProvider;
}

const build = (options: Record<string, unknown> = {}, p: OAuthProvider = provider()) =>
  oauth({ store: new MemoryProviderAccountStore(), providers: [p], ...options } as never);

const settings = (options: Record<string, unknown> = {}, p: OAuthProvider = provider()) =>
  resolveSettings({ store: new MemoryProviderAccountStore(), providers: [p], ...options } as never);

describe('oauth options: provider ids', () => {
  it('takes one to 32 lowercase letters, digits and inner hyphens', () => {
    for (const id of ['a', '0', 'a-b', 'a'.repeat(32)])
      expect(() => build({}, provider({ id }))).not.toThrow();

    for (const id of ['', 'A', '-a', 'a_b', 'ab!', 'a'.repeat(33), 123, undefined, null])
      expect(() => build({}, provider({ id }))).toThrow(/provider id/u);
  });

  it('refuses a duplicate id, an empty list and an empty or non-string issuer', () => {
    expect(() => build({ providers: [provider(), provider()] })).toThrow(
      /duplicate provider id p/u,
    );

    expect(() => build({ providers: [] })).toThrow();
    expect(() => build({}, provider({ issuer: '' }))).toThrow(/issuer must be a non-empty string/u);
    expect(() => build({}, provider({ issuer: 7 }))).toThrow(/issuer must be a non-empty string/u);
    expect(() => build({}, provider({ issuer: 'https://idp.example' }))).not.toThrow();
  });
});

describe('oauth options: redirect URIs', () => {
  it('takes https, and http only on a loopback host', () => {
    for (const redirectUri of [
      REDIRECT,
      'http://localhost/cb',
      'http://127.0.0.1:3000/cb',
      'http://[::1]/cb',
    ])
      expect(() => build({}, provider({ redirectUri }))).not.toThrow();
  });

  it('refuses everything else with one message', () => {
    for (const redirectUri of [
      'http://app.example/cb',
      'ftp://localhost/cb',
      'not a url',
      'https://app.example/cb#frag',
      'https://user@app.example/cb',
      'https://:pass@app.example/cb',
      undefined,
      123,
      null,
    ])
      expect(() => build({}, provider({ redirectUri }))).toThrow(
        /redirectUri must be an absolute/u,
      );
  });
});

describe('oauth options: http settings', () => {
  it('names the setting in the message of a timeout that is not a duration', () => {
    expect(() => settings({ http: { timeout: 'soon' } })).toThrow(/oauth: http\.timeout/u);
  });

  it('takes a URL given as a string only, for the client and for the redirect URI', async () => {
    const url = new URL('https://idp.example/x');

    expect(isAllowedUrlString(url, new Set())).toBe(false);
    expect(isAllowedUrlString('https://idp.example/x', new Set())).toBe(true);

    expect(() => build({}, provider({ redirectUri: new URL(REDIRECT) }))).toThrow(
      /redirectUri must be an absolute/u,
    );

    const client = createHttp({
      fetch: async () => new Response('{}'),
      timeoutMs: 1000,
      maxResponseBytes: 100,
    });

    await expect(client.getJson(url as unknown as string)).rejects.toMatchObject({
      reason: 'not_https',
    });
  });

  it('takes a timeout up to 60 seconds and no more, and above zero', () => {
    expect(() => settings({ http: { timeout: '60s' } })).not.toThrow();
    expect(() => settings({ http: { timeout: '61s' } })).toThrow(/at most 60 seconds/u);
    expect(() => settings({ http: { timeout: 0 } })).toThrow();
  });

  it('times a request out after 5 seconds unless told otherwise', async () => {
    const timeout = vi.spyOn(AbortSignal, 'timeout');
    const fetch = vi.fn(async () => new Response('{}'));

    await createHttp(settings({ http: { fetch } }).httpSettings).getJson('https://idp.example/x');
    expect(timeout).toHaveBeenLastCalledWith(5000);

    await createHttp(settings({ http: { fetch, timeout: '2s' } }).httpSettings).getJson(
      'https://idp.example/x',
    );

    expect(timeout).toHaveBeenLastCalledWith(2000);
  });

  it('caps a response at 64 KiB unless told otherwise', async () => {
    const answer = (bytes: number) => async () => new Response(`{"a":"${'x'.repeat(bytes - 8)}"}`);

    const fine = createHttp(settings({ http: { fetch: answer(64 * 1024) } }).httpSettings);
    const big = createHttp(settings({ http: { fetch: answer(64 * 1024 + 1) } }).httpSettings);

    await expect(fine.getJson('https://idp.example/x')).resolves.toBeTypeOf('object');

    await expect(big.getJson('https://idp.example/x')).rejects.toMatchObject({
      reason: 'response_too_large',
    });

    const roomy = settings({ http: { fetch: answer(64 * 1024 + 1), maxResponseBytes: 70_000 } });

    await expect(
      createHttp(roomy.httpSettings).getJson('https://idp.example/x'),
    ).resolves.toBeTypeOf('object');
  });
});

describe('oauth http client: headers, status and body', () => {
  const client = (fetch: typeof globalThis.fetch, max = 64) =>
    createHttp({ fetch, timeoutMs: 1000, maxResponseBytes: max });

  it('asks for JSON on a GET, and sends a form with its type on a POST, the caller headers on top', async () => {
    const seen: Array<{ method: string; headers: Headers; body: string }> = [];

    const http = client(async (input, init) => {
      const request = new Request(input, init);

      seen.push({ method: request.method, headers: request.headers, body: await request.text() });

      return new Response('{}');
    });

    await http.getJson('https://idp.example/a', { authorization: 'Bearer t' });
    await http.getJsonList('https://idp.example/b').catch(() => undefined);

    await http.postForm('https://idp.example/c', new URLSearchParams({ a: '1' }), {
      'x-extra': '1',
    });

    expect(seen.map((s) => s.method)).toEqual(['GET', 'GET', 'POST']);
    expect(seen[0]?.headers.get('accept')).toBe('application/json');
    expect(seen[0]?.headers.get('authorization')).toBe('Bearer t');
    expect(seen[1]?.headers.get('accept')).toBe('application/json');
    expect(seen[2]?.headers.get('accept')).toBe('application/json');
    expect(seen[2]?.headers.get('content-type')).toBe('application/x-www-form-urlencoded');
    expect(seen[2]?.headers.get('x-extra')).toBe('1');
    expect(seen[2]?.body).toBe('a=1');
  });

  it('answers only an object for getJson and only a list for getJsonList', async () => {
    for (const body of ['null', '[]', '5', '"s"'])
      await expect(
        client(async () => new Response(body)).getJson('https://i.example/x'),
      ).rejects.toMatchObject({ reason: 'invalid_json' });

    for (const body of ['{}', 'null', '5'])
      await expect(
        client(async () => new Response(body)).getJsonList('https://i.example/x'),
      ).rejects.toMatchObject({ reason: 'invalid_json' });

    await expect(
      client(async () => new Response('[1]')).getJsonList('https://i.example/x'),
    ).resolves.toEqual([1]);

    await expect(
      client(async () => new Response('not json')).getJson('https://i.example/x'),
    ).rejects.toMatchObject({ reason: 'invalid_json' });
  });

  it('refuses a status other than 200 by its number, with or without a body', async () => {
    const empty = client(async () => new Response(null, { status: 404 }));

    await expect(empty.getJson('https://i.example/x')).rejects.toMatchObject({
      reason: 'status_404',
    });

    await expect(
      client(async () => new Response('{}', { status: 201 })).getJson('https://i.example/x'),
    ).rejects.toMatchObject({ reason: 'status_201' });
  });

  it('stops reading a body it refuses', async () => {
    const cancelled = vi.fn();

    const stream = () =>
      new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(new TextEncoder().encode('{}'));
        },
        cancel: cancelled,
      });

    await expect(
      client(async () => new Response(stream(), { status: 500 })).getJson('https://i.example/x'),
    ).rejects.toMatchObject({ reason: 'status_500' });

    expect(cancelled).toHaveBeenCalledTimes(1);

    await expect(
      client(async () => new Response(stream(), { headers: { 'content-length': '1000' } })).getJson(
        'https://i.example/x',
      ),
    ).rejects.toMatchObject({ reason: 'response_too_large' });

    expect(cancelled).toHaveBeenCalledTimes(2);

    await expect(
      client(async () => new Response(null, { headers: { 'content-length': '1000' } })).getJson(
        'https://i.example/x',
      ),
    ).rejects.toMatchObject({ reason: 'response_too_large' });
  });

  it('measures the size by the declared length and by the bytes read, both inclusive of the cap', async () => {
    const exact = `{"a":"${'x'.repeat(64 - 8)}"}`;

    expect(exact.length).toBe(64);

    await expect(
      client(async () => new Response(exact, { headers: { 'content-length': '64' } })).getJson(
        'https://i.example/x',
      ),
    ).resolves.toBeTypeOf('object');

    await expect(
      client(async () => new Response(`${exact} `)).getJson('https://i.example/x'),
    ).rejects.toBeInstanceOf(OAuthError);

    await expect(
      client(
        async () => new Response(`${exact} `, { headers: { 'content-length': '65' } }),
      ).getJson('https://i.example/x'),
    ).rejects.toMatchObject({ reason: 'response_too_large' });

    await expect(
      client(async () => new Response('{}', { headers: { 'content-length': '65' } })).getJson(
        'https://i.example/x',
      ),
    ).rejects.toMatchObject({ reason: 'response_too_large' });
  });
});

describe('oauth defaults that no other path reads back', () => {
  it('allows no return path beyond the fallback unless the app lists some', () => {
    expect(settings().allowed).toEqual([]);
    expect(settings({ returnTo: { allowed: ['/app/'] } }).allowed).toEqual(['/app/']);
  });

  it('keeps the token purpose of a flow state', () => {
    expect(OAUTH_STATE_PURPOSE).toBe('oauth-state');
  });
});
