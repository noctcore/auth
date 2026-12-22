// The `stateStore` option: the states of sign-ins in progress in a store of
// their own, for a token table with a foreign key to the users, which refuses
// a row filed under an id no user has.
import { describe, expect, it } from 'vitest';
import {
  AuthConfigError,
  checkProduction,
  NO_SUCH_USER_ID,
  type StoredToken,
  type TokenStore,
} from '../../src';
import { github, oauth, OAUTH_STATE_PURPOSE, type OAuthOptions } from '../../src/plugins/oauth';
import { MemoryProviderAccountStore, memoryStores } from '../../src/testing';
import { meta, oauthApp } from './setup';

/** `store`, recording the tokens put into it; `refuses` throws on a put, as a foreign key would. */
function watched(store: TokenStore, refuses: (token: StoredToken) => boolean = () => false) {
  const puts: StoredToken[] = [];
  const put = store.put.bind(store);

  store.put = async (token) => {
    if (refuses(token)) throw new Error('violates foreign key constraint');

    puts.push(token);
    await put(token);
  };

  return puts;
}

/** A token table with a foreign key to the users: it knows no made-up id. */
const madeUp = (token: StoredToken) => token.userId.startsWith(NO_SUCH_USER_ID);

const person = { email: 'ada@example.com', emailVerified: true };

describe('oauth stateStore', () => {
  it('signs in with a token store that refuses an id no user has', async () => {
    const stateStore = memoryStores().tokens;
    const states = watched(stateStore);
    const app = await oauthApp({ plugin: { stateStore } });
    const tokens = watched(app.stores.tokens, madeUp);

    app.idp.user('s', person);

    expect(await app.signIn('s')).toMatchObject({ ok: true });
    expect(states).toHaveLength(1);
    expect(states[0]).toMatchObject({ purpose: OAUTH_STATE_PURPOSE, data: { provider: 'acme' } });
    expect(tokens.filter((token) => token.purpose === OAUTH_STATE_PURPOSE)).toEqual([]);
  });

  it('spends the state there once, and expires it on the clock of the app', async () => {
    const app = await oauthApp({ plugin: { stateStore: memoryStores().tokens } });

    app.idp.user('s', person);

    const used = await app.start();

    expect(await app.finish(app.idp.approve(used.url, 's'), app.cookieHeader(used))).toMatchObject({
      ok: true,
    });

    expect(await app.finish(app.idp.approve(used.url, 's'), app.cookieHeader(used))).toMatchObject({
      reason: 'state_unknown',
    });

    const late = await app.start();

    app.clock.advance(600_000);

    expect(await app.finish(app.idp.approve(late.url, 's'), app.cookieHeader(late))).toMatchObject({
      reason: 'state_expired',
    });
  });

  it('links from inside a session through it too', async () => {
    const stateStore = memoryStores().tokens;
    const states = watched(stateStore);
    const app = await oauthApp({ plugin: { stateStore } });
    const user = await app.passwordUser();

    watched(app.stores.tokens, madeUp);
    app.idp.user('s', person);

    expect(await app.link(user.session, 's')).toMatchObject({ ok: true });
    expect(states).toMatchObject([{ data: { intent: 'link', userId: user.userId } }]);
  });

  it('removes the state there when the provider cannot build its URL', async () => {
    const stateStore = memoryStores().tokens;
    const states = watched(stateStore);

    const app = await oauthApp({
      plugin: { stateStore },
      oidc: { issuer: 'https://gone.example' },
    });

    expect(await app.auth.oauth.authorize({ provider: 'acme', meta: meta() })).toMatchObject({
      reason: 'provider_unavailable',
    });

    expect(states).toHaveLength(1);
    expect(await stateStore.find(OAUTH_STATE_PURPOSE, states[0]?.hash ?? '')).toBeNull();
  });

  it('removes the state there when the plugin refuses the URL of the provider', async () => {
    const stateStore = memoryStores().tokens;
    const states = watched(stateStore);

    const app = await oauthApp({
      plugin: {
        stateStore,
        providers: [
          {
            id: 'stateless',
            issuer: 'https://idp.example',
            redirectUri: 'https://app.example/auth/callback/stateless',
            // Leaves the state and the challenge out.
            authorizationUrl: () => Promise.resolve(new URL('https://idp.example/authorize')),
            exchange: () => Promise.reject(new Error('never reached')),
          },
        ],
      },
    });

    expect(await app.auth.oauth.authorize({ provider: 'stateless', meta: meta() })).toMatchObject({
      reason: expect.stringMatching(/^authorization_url_/u) as string,
    });

    expect(states).toHaveLength(1);
    expect(await stateStore.find(OAUTH_STATE_PURPOSE, states[0]?.hash ?? '')).toBeNull();
  });

  it('keeps the states in `stores.tokens` without the option', async () => {
    const app = await oauthApp();
    const tokens = watched(app.stores.tokens);

    app.idp.user('s', person);

    expect(await app.signIn('s')).toMatchObject({ ok: true });
    expect(tokens.map((token) => token.purpose)).toContain(OAUTH_STATE_PURPOSE);
  });

  const options = (stateStore?: unknown): OAuthOptions => ({
    store: new MemoryProviderAccountStore(),
    ...(stateStore === undefined ? {} : { stateStore: stateStore as TokenStore }),
    providers: [
      github({
        clientId: 'id',
        clientSecret: 'secret',
        redirectUri: 'https://app.example/api/oauth/github/callback',
      }),
    ],
  });

  it.each([null, 'tokens', {}, { put: () => undefined, find: () => undefined }])(
    'refuses %j as a store when the plugin is created',
    (value) => {
      expect(() => oauth(options(value))).toThrow(AuthConfigError);
      expect(() => oauth(options(value))).toThrow('stateStore must be a TokenStore');
    },
  );

  it('is declared for the production check only when given', () => {
    const messages = (plugin: ReturnType<typeof oauth>) =>
      checkProduction({ secret: '', mailer: undefined, plugins: [plugin] } as never)
        .filter((finding) => finding.id === 'plugin-store')
        .map((finding) => finding.message.split(' ')[0]);

    expect(messages(oauth(options()))).toEqual(['`oauth.store`']);

    expect(messages(oauth(options(memoryStores().tokens)))).toEqual([
      '`oauth.store`',
      '`oauth.stateStore`',
    ]);
  });
});
