// A246: the test identity provider registered in a production config.
//
// `testOidcProvider()` signs in whoever the test names, with a key anyone can
// derive from its seed. In a production config it would be a "Sign in with"
// button that opens every account an attacker names. So it refuses to be
// made under `NODE_ENV` production; the provider it hands the OAuth plugin
// carries a mark the plugin passes on to itself (an object spread keeps it),
// and `createAuth` refuses a config whose plugins carry it under production
// or without `allowTestHelpers: true`, even in a process where no record of
// the testing entry point was written; a wrapper that drops the mark still
// leaves the record, and its calls refuse once `NODE_ENV` says production, so
// a sign-in through it fails closed. Its requests never leave the process.
//
// Stopped by: app-testing/oidc-provider.ts (`testOidcProvider`, `provider`
//   and every call of the provider run `assertHelperRuns`; the provider is
//   marked with `markTestHelper`; its HTTP client's `fetch` is the test
//   provider's own `handle`), plugins/oauth/index.ts (`oauth` marks the plugin
//   when a provider carries the mark), shared/test-helpers.ts
//   (`assertTestHelpers` reads the plugins' marks).
// Learn: Design choices (/auth/learn/design-choices/)
import { afterEach, describe, expect, it, vi } from 'vitest';

import { oauth, type OAuthProvider } from '../../src/plugins/oauth';
import { MemoryProviderAccountStore } from '../../src/testing';
import { testOidcProvider } from '../../src/testing-entry';
import { assertTestHelpers } from '../../src/shared/test-helpers';
import { meta, setup } from './support';

afterEach(() => {
  vi.unstubAllEnvs();
});

const REDIRECT = 'https://app.example/auth/callback/test-oidc';

function plugin(provider: OAuthProvider, fetch?: typeof globalThis.fetch) {
  return oauth({
    store: new MemoryProviderAccountStore(),
    providers: [provider],
    ...(fetch ? { http: { fetch } } : {}),
  });
}

describe('A246: the test identity provider registered in a production config', () => {
  it('refuses to be made, or to make its provider, under NODE_ENV production', () => {
    const idp = testOidcProvider();

    vi.stubEnv('NODE_ENV', 'Production');

    expect(() => testOidcProvider()).toThrow(
      /testOidcProvider refused to run: NODE_ENV is production/u,
    );

    expect(() => idp.provider({ redirectUri: REDIRECT })).toThrow(
      /testOidcProvider refused to run/u,
    );
  });

  it('createAuth refuses a config whose oauth plugin holds it, under production and without the flag, even with no record written', () => {
    const provider = testOidcProvider().provider({ redirectUri: REDIRECT });

    for (const held of [provider, { ...provider }]) {
      const plugins = [plugin(held)];

      expect(() => assertTestHelpers({ plugins }, false)).toThrow(
        /the config holds testOidcProvider from @noctcore\/auth\/testing. Pass allowTestHelpers: true/u,
      );

      vi.stubEnv('NODE_ENV', 'production');

      expect(() => assertTestHelpers({ plugins, allowTestHelpers: true }, false)).toThrow(
        /the config holds testOidcProvider from @noctcore\/auth\/testing and NODE_ENV is production/u,
      );

      expect(() => setup({ plugins })).toThrow(/createAuth refused to start/u);

      vi.unstubAllEnvs();
    }
  });

  it('a wrapper that drops the mark fails closed: its sign-in refuses once NODE_ENV says production', async () => {
    let now = () => 0;
    const idp = testOidcProvider({ now: () => now() });
    const inner = idp.provider({ redirectUri: REDIRECT });

    const wrapper: OAuthProvider = {
      id: inner.id,
      issuer: inner.issuer as string,
      redirectUri: inner.redirectUri,
      authorizationUrl: (input, context) => inner.authorizationUrl(input, context),
      exchange: (input, context) => inner.exchange(input, context),
    };

    const plugged = plugin(wrapper);
    const env = setup({ plugins: [plugged] });

    const flows = (env.auth as unknown as { oauth: ReturnType<NonNullable<typeof plugged.flows>> })
      .oauth;

    now = () => env.clock.now();

    // A flow started before the switch, finished after it.
    const started = await flows.authorize({ provider: 'test-oidc', meta: meta() });

    if (!started.ok) throw new Error(started.reason);

    const params = Object.fromEntries(idp.approve(started.value.url).searchParams);

    vi.stubEnv('NODE_ENV', 'production');

    expect(await flows.authorize({ provider: 'test-oidc', meta: meta() })).toEqual({
      ok: false,
      code: 'oauth_failed',
      reason: 'provider_unavailable',
    });

    expect(
      await flows.callback({
        provider: 'test-oidc',
        params,
        cookieHeader: `${started.value.cookie.name}=${started.value.cookie.value}`,
        session: null,
        meta: meta(),
      }),
    ).toMatchObject({ ok: false, code: 'oauth_failed' });

    expect(
      await env.stores.users.findCredentialByEmail('test-user@example.test' as never),
    ).toBeNull();
  });

  it('never sends a request out of the process, whatever fetch the plugin was given', async () => {
    const outside = vi.fn<typeof globalThis.fetch>(() => Promise.reject(new Error('network')));
    const idp = testOidcProvider();
    const plugged = plugin(idp.provider({ redirectUri: REDIRECT }), outside);
    const env = setup({ plugins: [plugged] });

    const flows = (env.auth as unknown as { oauth: ReturnType<NonNullable<typeof plugged.flows>> })
      .oauth;

    const started = await flows.authorize({ provider: 'test-oidc', meta: meta() });

    if (!started.ok) throw new Error(started.reason);

    expect(started.value.url.startsWith('https://oidc.test/authorize?')).toBe(true);
    expect(outside).not.toHaveBeenCalled();
  });
});
