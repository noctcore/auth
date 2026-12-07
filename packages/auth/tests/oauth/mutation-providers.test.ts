// Pins the named providers and the generic OIDC provider at their edges: the
// exact requests they send, the reason each refusal carries, and the way each
// reads an identity out of an answer that is nearly right.
import { describe, expect, it } from 'vitest';
import { discord, github, google, oidc, OAuthError } from '../../src/plugins/oauth';
import { createHttp, type OAuthHttp } from '../../src/plugins/oauth/http';
import { record } from '../../src/plugins/oauth/oauth2';
import { verifyIdToken } from '../../src/plugins/oauth';
import type { ProviderContext } from '../../src/plugins/oauth/provider';
import {
  CLIENT_ID,
  CLIENT_SECRET,
  ISSUER,
  REDIRECT_URI,
  fixtureIdp,
  rsaKey,
  signRs256,
} from './fixture-idp';

const credentials = {
  clientId: 'id',
  clientSecret: 'secret',
  redirectUri: 'https://app.example/auth/callback/x',
};

const NOW = Date.UTC(2026, 0, 1);

interface Call {
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
}

/** An HTTP client that answers the token request and then each GET from `answer`. */
function stub(answer: (url: string) => unknown) {
  const calls: Call[] = [];

  const http: OAuthHttp = {
    getJson: async (url, headers = {}) => {
      calls.push({ url, headers });

      return answer(url) as Record<string, unknown>;
    },
    getJsonList: async (url, headers = {}) => {
      calls.push({ url, headers });

      return answer(url) as unknown[];
    },
    postForm: async () => ({ access_token: 'at', token_type: 'bearer' }),
  };

  return { context: { http, now: () => NOW } satisfies ProviderContext, calls };
}

const input = (issuer: string | null) => ({ code: 'c', codeVerifier: 'v', nonce: 'n', issuer });

async function refusal(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof OAuthError) return error.reason;

    throw error;
  }

  throw new Error('expected a refusal');
}

describe('record', () => {
  it('is the value for a plain object and null for everything else', () => {
    const object = { a: 1 };

    expect(record(object)).toBe(object);
    expect(record({})).toEqual({});

    for (const value of [null, undefined, [], [1], 5, 'x', true]) expect(record(value)).toBeNull();
  });
});

describe('discord', () => {
  const identify = async (user: Record<string, unknown>) => {
    const { context, calls } = stub(() => user);
    const identity = await discord(credentials).exchange(input('https://discord.com'), context);

    return { identity, calls };
  };

  it('asks the users endpoint with the access token', async () => {
    const { calls } = await identify({ id: '1', email: 'a@example.com', verified: true });

    expect(calls).toEqual([
      {
        url: 'https://discord.com/api/v10/users/@me',
        headers: { authorization: 'Bearer at' },
      },
    ]);
  });

  it('reads the address as a string or null, and the flag only beside an address', async () => {
    expect(
      (await identify({ id: '1', email: 'a@example.com', verified: true })).identity,
    ).toMatchObject({ email: 'a@example.com', emailVerified: true });

    expect((await identify({ id: '1', email: 5, verified: true })).identity).toMatchObject({
      email: null,
      emailVerified: false,
    });

    expect((await identify({ id: '1', verified: true })).identity).toMatchObject({
      email: null,
      emailVerified: false,
    });

    expect(
      (await identify({ id: '1', email: 'a@example.com', verified: 'true' })).identity,
    ).toMatchObject({ emailVerified: false });
  });
});

describe('github', () => {
  const emails = (list: unknown[]) => stub((url) => (url.endsWith('/user') ? { id: 7 } : list));

  it('sends the API version, the media type and a user agent on both requests', async () => {
    const { context, calls } = emails([{ primary: true, verified: true, email: 'a@example.com' }]);

    await github(credentials).exchange(input(null), context);

    expect(calls.map((call) => call.url)).toEqual([
      'https://api.github.com/user',
      'https://api.github.com/user/emails',
    ]);

    for (const call of calls)
      expect(call.headers).toEqual({
        accept: 'application/vnd.github+json',
        authorization: 'Bearer at',
        'x-github-api-version': '2022-11-28',
        'user-agent': 'noctcore-auth',
      });
  });

  it('refuses a verified primary that carries no address string', async () => {
    const { context } = emails([{ primary: true, verified: true, email: 5 }]);
    const identity = await github(credentials).exchange(input(null), context);

    expect(identity).toMatchObject({ subject: '7', email: null, emailVerified: false });
  });
});

describe('named provider options', () => {
  it('refuses a client id or secret that is not a non-empty string', () => {
    for (const value of [5, undefined, null, '']) {
      expect(() => github({ ...credentials, clientId: value as never })).toThrow(
        'github github: clientId is required',
      );

      expect(() => github({ ...credentials, clientSecret: value as never })).toThrow(
        'github github: clientSecret is required',
      );

      expect(() => google({ ...credentials, clientSecret: value as never })).toThrow(
        'google google: clientSecret is required',
      );
    }
  });

  it('names the provider and its id when the scopes are not a list of strings', () => {
    expect(() => github({ ...credentials, id: 'gh', scopes: 'user:email' as never })).toThrow(
      /^github gh: scopes/u,
    );
  });
});

describe('oidc cache lifetime', () => {
  const base = { id: 'acme', issuer: ISSUER, clientId: CLIENT_ID, redirectUri: REDIRECT_URI };

  it('takes up to 24 hours, and names the option in the message of one that is no duration', () => {
    expect(() => oidc({ ...base, cacheTtl: '24h' })).not.toThrow();
    expect(() => oidc({ ...base, cacheTtl: '25h' })).toThrow(/at most 24 hours/u);
    expect(() => oidc({ ...base, cacheTtl: 'soon' as never })).toThrow(/oidc acme: cacheTtl/u);
  });
});

describe('oidc discovery', () => {
  const provider = (issuer = ISSUER) =>
    oidc({ id: 'acme', issuer, clientId: CLIENT_ID, redirectUri: REDIRECT_URI });

  const urlInput = { state: 's', codeVerifier: 'v', nonce: 'n' };

  const document = (extra: Record<string, unknown> = {}, issuer = ISSUER) => ({
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    jwks_uri: `${issuer}/jwks`,
    ...extra,
  });

  it('names the discovery endpoint that is not https, the wrong issuer and a weak PKCE list', async () => {
    const run = (doc: Record<string, unknown>) =>
      refusal(provider().authorizationUrl(urlInput, stub(() => doc).context));

    for (const name of ['authorization_endpoint', 'token_endpoint', 'jwks_uri'])
      expect(await run(document({ [name]: 'http://idp.example/x' }))).toBe(`discovery_${name}`);

    expect(await run(document({}, 'https://other.example'))).toBe('discovery_issuer');

    expect(await run(document({ code_challenge_methods_supported: ['plain'] }))).toBe(
      'discovery_pkce',
    );
  });

  it('asks the well-known path of the issuer with its trailing slashes dropped', async () => {
    for (const issuer of ['https://idp.example', 'https://idp.example/', 'https://idp.example//']) {
      const { context, calls } = stub(() => document({}, issuer));

      await provider(issuer).authorizationUrl(urlInput, context);

      expect(calls.map((call) => call.url)).toEqual([
        'https://idp.example/.well-known/openid-configuration',
      ]);
    }
  });

  it('remembers a failure for 30 seconds as an error, and tries again at 30 seconds', async () => {
    let now = NOW;
    let asked = 0;

    const http: OAuthHttp = {
      getJson: async () => {
        asked++;

        // eslint-disable-next-line @typescript-eslint/only-throw-error
        if (asked === 1) throw 'plain string';

        return document();
      },
      getJsonList: async () => [],
      postForm: async () => ({}),
    };

    const context = { http, now: () => now };
    const p = provider();

    await expect(p.authorizationUrl(urlInput, context)).rejects.toBe('plain string');

    now += 29_999;

    const remembered = await p.authorizationUrl(urlInput, context).catch((error: unknown) => error);

    expect(remembered).toBeInstanceOf(OAuthError);
    expect((remembered as OAuthError).reason).toBe('discovery_failed');
    expect(asked).toBe(1);

    now += 1;

    await expect(p.authorizationUrl(urlInput, context)).resolves.toBeInstanceOf(URL);
    expect(asked).toBe(2);
  });

  it('reads the address of a verified token only when it is a string', async () => {
    const idp = await fixtureIdp({ now: () => NOW });

    const p = oidc({
      id: 'acme',
      issuer: ISSUER,
      clientId: CLIENT_ID,
      clientSecret: CLIENT_SECRET,
      redirectUri: REDIRECT_URI,
    });

    const context = {
      http: createHttp({ fetch: idp.fetch, timeoutMs: 1000, maxResponseBytes: 64 * 1024 }),
      now: () => NOW,
    };

    const run = async (claims: Record<string, unknown>) => {
      idp.tweaks.claims = (base) => ({ ...base, ...claims });

      const url = await p.authorizationUrl(
        { state: 's'.repeat(64), codeVerifier: 'v'.repeat(64), nonce: 'n'.repeat(64) },
        context,
      );

      const approved = idp.approve(url.toString(), 'sub-1');

      return p.exchange(
        {
          code: approved.get('code') ?? '',
          codeVerifier: 'v'.repeat(64),
          nonce: 'n'.repeat(64),
          issuer: null,
        },
        context,
      );
    };

    expect(await run({ email: 'a@example.com', email_verified: true })).toMatchObject({
      email: 'a@example.com',
      emailVerified: true,
    });

    expect(await run({ email: 5, email_verified: true })).toMatchObject({ email: null });
    expect(await refusal(run({ iss: 'Stryker was here' }))).toBe('id_token_issuer');
  });
});

describe('an ID token offered without the issuer aliases', () => {
  it('refuses an issuer that only an alias list would take', async () => {
    const { privateKey, jwk } = await rsaKey();

    const token = await signRs256(
      privateKey,
      { alg: 'RS256', kid: 'k1' },
      {
        iss: 'Stryker was here',
        sub: 's',
        aud: CLIENT_ID,
        iat: NOW / 1000,
        exp: NOW / 1000 + 60,
        nonce: 'n'.repeat(64),
      },
    );

    const refused = refusal(
      verifyIdToken({
        token,
        keys: async () => [jwk],
        issuer: ISSUER,
        clientId: CLIENT_ID,
        nonce: 'n'.repeat(64),
        algorithms: ['RS256'],
        now: NOW,
      }),
    );

    expect(await refused).toBe('id_token_issuer');

    const withExtra = await signRs256(
      privateKey,
      { alg: 'RS256', kid: 'k1' },
      {
        iss: ISSUER,
        sub: 's',
        aud: CLIENT_ID,
        iat: NOW / 1000,
        exp: NOW / 1000 + 60,
        nonce: 'n'.repeat(64),
      },
    );

    expect(
      await refusal(
        verifyIdToken({
          token: `${withExtra}.extra`,
          keys: async () => [jwk],
          issuer: ISSUER,
          clientId: CLIENT_ID,
          nonce: 'n'.repeat(64),
          algorithms: ['RS256'],
          now: NOW,
        }),
      ),
    ).toBe('id_token_malformed');
  });
});
