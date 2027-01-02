// Shared setup for the provider token refresh tests: an app with the OAuth
// plugin keeping tokens under the shipped AES-GCM cipher, on the fixture
// provider (which rotates refresh tokens and detects reuse), a second auth
// instance over the same stores (another process sharing the database and
// the counter store), and helpers that hold the provider's answer.
import { createAuth, type AuthConfig, type AuthPlugin, type StoredSession } from '../../src';
import { aesGcmCipher } from '../../src/cipher/aes-gcm';
import { definePlugin } from '../../src/core/plugins';
import { KEYED_HASH_PURPOSE } from '../../src/crypto/purposes';
import { oauth, oauthFlows, oidc, type OAuthOptions } from '../../src/plugins/oauth';
import type { AuthUser } from '../../src/ports/stores';
import { plainHasher, recordingAudit, recordingMailer } from '../../src/testing';
import { SECRET } from '../flows/setup';
import { CLIENT_ID, CLIENT_SECRET, ISSUER, REDIRECT_URI } from './fixture-idp';
import { oauthApp, type OAuthAppOptions } from './setup';

export { meta } from './setup';

type Session = StoredSession<Record<string, never>>;
type Config = AuthConfig<AuthUser, Record<string, never>, readonly AuthPlugin[]>;

const KEY = Buffer.from(new Uint8Array(32).map((_, i) => (i * 53 + 7) % 256)).toString('base64');

/** The shipped cipher under one fixed test key. */
export const tokenCipher = () => aesGcmCipher({ keys: { k1: KEY }, current: 'k1' });

/** A refresh claim lasts twice the HTTP timeout (5 s by default) plus 10 s. */
export const CLAIM_MS = 2 * 5_000 + 10_000;

/** The fixture's tokens live an hour. */
export const TOKEN_LIFE_MS = 3_600_000;

/** Waits real time (the waiting call looks every 100 ms of real time). */
export const pause = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** Waits until `ready()` holds, for at most two seconds of real time. */
export async function until(ready: () => boolean): Promise<void> {
  for (let tries = 0; tries < 200 && !ready(); tries++) await pause(10);

  if (!ready()) throw new Error('timed out waiting');
}

/** Reads the keyed hash and the throttle the plugin builds its refresh claim from. */
const probe = definePlugin({
  id: 'probe',
  flows: (context) => ({
    accountKey: (provider: string, subject: string) =>
      context.keyedHash(KEYED_HASH_PURPOSE.oauthAccount, `${provider}:${subject}`),
    throttle: context.throttle,
  }),
});

export async function refreshApp(options: OAuthAppOptions = {}) {
  const cipher = tokenCipher();

  const app = await oauthApp({
    ...options,
    plugin: { tokens: { cipher }, ...options.plugin },
    config: {
      // Sessions outlive the hour the tests move the clock by.
      session: { absoluteTtl: '30d', idleTimeout: '1d' },
      ...options.config,
      plugins: [...(options.config?.plugins ?? []), probe],
    },
  });

  const auth = app.auth as typeof app.auth & {
    probe: ReturnType<NonNullable<typeof probe.flows>>;
  };

  /** Signs `subject` in through the provider (a new account); the tokens are kept. */
  async function providerUser(subject = 'sub-1') {
    app.idp.user(subject, { email: `${subject}@example.com`, emailVerified: true });

    const result = await app.signIn(subject);

    if (!result.ok || result.value.kind !== 'session')
      throw new Error(`sign-in failed: ${result.ok ? result.value.kind : result.reason}`);

    const session = result.value.session.session as Session;

    return { session, token: result.value.session.token, userId: session.userId, subject };
  }

  /** The kept tokens of the session's account, opened. */
  async function kept(session: Session, provider = 'acme') {
    const tokens = await auth.oauth.providerTokens({ session, provider });

    if (!tokens.ok) throw new Error(`providerTokens failed: ${tokens.reason}`);

    return tokens.value;
  }

  /** Moves the clock to `left` ms before the kept access token expires (inside the skew by default). */
  function ageTokens(left = 30_000) {
    app.clock.advance(TOKEN_LIFE_MS - left);
  }

  /** Holds every refresh at the provider until `release()`. */
  function holdRefreshes() {
    let release = (): void => undefined;

    app.idp.tweaks.holdRefresh = new Promise<void>((resolve) => (release = resolve));

    return () => {
      app.idp.tweaks.holdRefresh = undefined;
      release();
    };
  }

  /**
   * Another auth instance over the same stores, the same key and the same
   * cipher key: another process of the app, logging to `logger` when given.
   */
  function otherProcess(plugin: Partial<OAuthOptions> = {}, logger?: Config['logger']) {
    const other = createAuth({
      allowTestHelpers: true,
      stores: app.stores,
      password: { hasher: plainHasher(), breachCheck: false },
      secret: SECRET,
      urls: {
        resetPassword: (token: string) => `https://app.example/reset#${token}`,
        verifyEmail: (token: string) => `https://app.example/verify#${token}`,
        confirmEmailChange: (token: string) => `https://app.example/email/confirm#${token}`,
        revertEmailChange: (token: string) => `https://app.example/email/revert#${token}`,
      },
      mailer: recordingMailer(),
      audit: recordingAudit(),
      clock: app.clock,
      ...(logger ? { logger } : {}),
      plugins: [
        oauth({
          store: app.store,
          providers: [
            oidc({
              id: 'acme',
              issuer: ISSUER,
              clientId: CLIENT_ID,
              clientSecret: CLIENT_SECRET,
              redirectUri: REDIRECT_URI,
            }),
          ],
          http: { fetch: app.idp.fetch },
          tokens: { cipher: tokenCipher() },
          ...plugin,
        }),
      ],
    } as Config);

    const flows = oauthFlows(other);

    if (!flows) throw new Error('the other process has no OAuth flows');

    return flows;
  }

  return {
    ...app,
    auth,
    cipher,
    providerUser,
    kept,
    ageTokens,
    holdRefreshes,
    otherProcess,
    /** The refresh claim's key for an account, as the plugin builds it. */
    claimKey: (subject: string, provider = 'acme') => auth.probe.accountKey(provider, subject),
  };
}

export type RefreshApp = Awaited<ReturnType<typeof refreshApp>>;
