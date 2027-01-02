// Type and runtime tests for `OAuthFlows` and `oauthFlows(auth)`: optional
// OAuth plugins (configured from credentials at startup) need no type cast.
import { describe, expect, expectTypeOf, it } from 'vitest';
import { createAuth, type AuthPlugin, type AuthUser, type StoredSession } from '../../src';
import { github, oauth, oauthFlows, type OAuthFlows } from '../../src/plugins/oauth';
import {
  MemoryProviderAccountStore,
  memoryStores,
  plainHasher,
  recordingMailer,
} from '../../src/testing';

const SECRET = 'a-very-long-test-secret-of-at-least-32-bytes';

function baseConfig() {
  return {
    allowTestHelpers: true,
    stores: memoryStores(),
    password: { hasher: plainHasher(), breachCheck: false as const },
    secret: SECRET,
    urls: { resetPassword: (token: string) => `https://app.example/reset#${token}` },
    mailer: recordingMailer(),
  };
}

function makeOAuth<A = Record<string, never>>() {
  return oauth<A>({
    store: new MemoryProviderAccountStore(),
    providers: [
      github({
        clientId: 'client-id',
        clientSecret: 'client-secret',
        redirectUri: 'https://app.example/callback/github',
      }),
    ],
  });
}

describe('OAuthFlows and oauthFlows(auth)', () => {
  it('returns the installed OAuth flows without a cast when the plugin is conditional', () => {
    const enabled = Boolean(1);
    const plugin = enabled ? makeOAuth() : null;

    const auth = createAuth({
      ...baseConfig(),
      plugins: plugin ? [plugin] : [],
    });

    const flows = oauthFlows(auth);

    expectTypeOf(flows).toEqualTypeOf<OAuthFlows | null>();
    expect(flows).toBe(auth.oauth);
    expect(flows?.stateCookieName()).toBe('__Host-oauth-state');
  });

  it('returns null when the OAuth plugin was not installed', () => {
    const enabled = Boolean(0);
    const plugin = enabled ? makeOAuth() : null;

    const auth = createAuth({
      ...baseConfig(),
      plugins: plugin ? [plugin] : [],
    });

    const flows = oauthFlows(auth);

    expectTypeOf(flows).toEqualTypeOf<OAuthFlows | null>();
    expect(flows).toBeNull();
  });

  it('works with no plugins and with widened AuthPlugin[] arrays', () => {
    const bare = createAuth(baseConfig());
    const bareFlows = oauthFlows(bare);

    expectTypeOf(bareFlows).toEqualTypeOf<OAuthFlows | null>();
    expect(bareFlows).toBeNull();

    const list: AuthPlugin[] = [makeOAuth()];
    const dynamic = createAuth({ ...baseConfig(), plugins: list });
    const dynamicFlows = oauthFlows(dynamic);

    expectTypeOf(dynamicFlows).toEqualTypeOf<OAuthFlows | null>();
    expect(dynamicFlows).not.toBeNull();
    expect(dynamicFlows?.stateCookieName()).toBe('__Host-oauth-state');
  });

  it('preserves custom session attributes A on OAuthFlows<A>', () => {
    interface TenantAttrs {
      readonly tenantId: string;
    }

    const enabled = Boolean(1);
    const plugin = enabled ? makeOAuth<TenantAttrs>() : null;

    const auth = createAuth<AuthUser, TenantAttrs, readonly AuthPlugin[]>({
      ...baseConfig(),
      session: {
        attributes: {
          parse: (raw: unknown): TenantAttrs => raw as TenantAttrs,
        },
      },
      plugins: plugin ? [plugin] : [],
    });

    const flows = oauthFlows(auth);

    expectTypeOf(flows).toEqualTypeOf<OAuthFlows<TenantAttrs> | null>();

    if (flows) {
      expectTypeOf(flows.accounts).parameter(0).toEqualTypeOf<StoredSession<TenantAttrs>>();

      expectTypeOf<StoredSession<Record<string, never>>>().not.toExtend<
        Parameters<typeof flows.accounts>[0]
      >();
    }

    expect(flows).not.toBeNull();
  });

  it('matches auth.oauth directly when the plugin is installed unconditionally', () => {
    const auth = createAuth({
      ...baseConfig(),
      plugins: [makeOAuth()],
    });

    expectTypeOf(auth.oauth).toEqualTypeOf<OAuthFlows>();
    expect(oauthFlows(auth)).toBe(auth.oauth);
  });

  it('returns null for non-objects, inherited oauth properties, and incomplete objects', () => {
    const installed = createAuth({ ...baseConfig(), plugins: [makeOAuth()] });

    expect(oauthFlows(null as never)).toBeNull();
    expect(oauthFlows(undefined as never)).toBeNull();
    expect(oauthFlows('auth' as never)).toBeNull();

    const inherited = Object.create({
      requireFreshAuth: installed.requireFreshAuth,
      oauth: installed.oauth,
    }) as typeof installed;

    expect(oauthFlows(inherited)).toBeNull();

    expect(oauthFlows({ requireFreshAuth: installed.requireFreshAuth, oauth: null })).toBeNull();

    expect(
      oauthFlows({ requireFreshAuth: installed.requireFreshAuth, oauth: undefined }),
    ).toBeNull();

    expect(
      oauthFlows({ requireFreshAuth: installed.requireFreshAuth, oauth: { authorize: () => {} } }),
    ).toBeNull();
  });
});
